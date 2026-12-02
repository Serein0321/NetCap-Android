#pragma once
// Root recovery for a root-private schema1/2 ownership journal. This is not an
// inter-process xtables transaction: -w locks ONE command only. An unrelated root
// writer can race between verification and deletion; root adversaries are outside
// the ownership model. Accidental edits/references are rejected before deletion.
#include "route_journal.h"
#include <algorithm>
#include <sstream>
#include <dirent.h>

namespace netcap_route_recovery {
using namespace netcap_route_journal;
enum class Outcome { Clean, Quarantine, CurrentAbsentOldUnverified };
constexpr size_t kMaxSnapshot=1024*1024;
struct Snapshot {
    RuleSnapshot owned;
    // All policies, declarations and foreign rules, preserving order and duplicates.
    std::vector<std::vector<std::string>> foreign;
    std::vector<size_t> reference_positions;
    bool operator==(const Snapshot& b)const{return owned==b.owned&&foreign==b.foreign&&reference_positions==b.reference_positions;}
};
// Strict bounded -S lexer: quoting is data, never shell evaluation. Reject escapes,
// controls and unclosed quotes rather than guessing how iptables serialized them.
inline bool tokens(const std::string& line,std::vector<std::string>& out){
    if(line.empty()||line.size()>8192)return false;
    std::string token;bool quoted=false,started=false;
    for(unsigned char c:line){
        if(c<32||c>126||c=='\\')return false;
        if(c=='"'){quoted=!quoted;started=true;continue;}
        if(c==' '&&!quoted){if(started){out.push_back(token);token.clear();started=false;}continue;}
        token+=char(c);started=true;
    }
    if(quoted)return false;if(started)out.push_back(token);
    return !out.empty()&&out.size()<=128;
}
inline void normalize(std::vector<std::string>& t){
    // libxt_tcp inserts this exact implicit matcher before --dport when serializing.
    for(size_t i=0;i+2<t.size();++i)if(t[i]=="-m"&&t[i+1]=="tcp"&&t[i+2]=="--dport"){
        t.erase(t.begin()+i,t.begin()+i+2);break;
    }
}
inline bool parse(const std::string& text,const Scope& scope,uint64_t ns,Snapshot& output){
    if(!valid(scope)||!ns||text.empty()||text.size()>kMaxSnapshot||text.back()!='\n')return false;
    Snapshot s;s.owned={true,false,ns,{},{}};const std::string chain="NC_"+scope.session;
    std::istringstream in(text);std::string line;size_t rows=0;
    bool output_policy=false;std::vector<std::string> declared;
    while(std::getline(in,line)){
        if(++rows>16384)return false;std::vector<std::string> t;if(!tokens(line,t))return false;
        if((t[0]=="-P"&&t.size()==3)||(t[0]=="-N"&&t.size()==2)){
            if(std::find(declared.begin(),declared.end(),t[1])!=declared.end())return false;
            declared.push_back(t[1]);
            if(t[1]==chain){if(t[0]!="-N")return false;s.owned.chain=true;}
            else {s.foreign.push_back(t);if(t[0]=="-P"&&t[1]=="OUTPUT")output_policy=true;}
            continue;
        }
        if(t[0]!="-A"||t.size()<4||std::find(declared.begin(),declared.end(),t[1])==declared.end())return false;
        bool references=false;
        // Any occurrence outside its chain is conservatively treated as a reference,
        // including goto, an unexpected extension argument, or a comment collision.
        for(size_t i=2;i<t.size();++i)if(t[i]==chain)references=true;
        if(t[1]==chain||references){
            t.erase(t.begin());normalize(t);
            if(t[0]==chain)s.owned.rules.push_back(t);else {s.owned.references.push_back(t);s.reference_positions.push_back(s.foreign.size());}
        }else s.foreign.push_back(t);
    }
    if(!output_policy||(!s.owned.chain&&(!s.owned.rules.empty()||!s.owned.references.empty())))return false;
    output=std::move(s);return true;
}
inline bool namespace_identity(int pinned,uint64_t& value){
    struct stat a{},b{};if(pinned<0||fstat(pinned,&a)||stat("/proc/self/ns/net",&b)||a.st_dev!=b.st_dev||a.st_ino!=b.st_ino)return false;
    value=a.st_ino;return value!=0;
}
inline bool trusted_platform(){
    if(getuid()!=0||geteuid()!=0)return false;
    std::ifstream se("/sys/fs/selinux/enforce");std::string enforcing,extra;
    if(!std::getline(se,enforcing)||enforcing!="1"||std::getline(se,extra))return false;
    struct stat st{};return lstat("/system/bin/iptables",&st)==0&&S_ISREG(st.st_mode)&&st.st_uid==0&&!(st.st_mode&0022)&&access("/system/bin/iptables",X_OK)==0;
}
class RootExecutor {
    int ns_;
public:
    explicit RootExecutor(int pinned_namespace):ns_(pinned_namespace){}
    bool snapshot(const Scope& scope,Snapshot& out){
        uint64_t ns=0;if(!trusted_platform()||!namespace_identity(ns_,ns))return false;
        int pipefd[2];if(pipe2(pipefd,O_CLOEXEC|O_NONBLOCK))return false;
        pid_t child=fork();if(child<0){close(pipefd[0]);close(pipefd[1]);return false;}
        if(child==0){
            close(pipefd[0]);int flags=fcntl(pipefd[1],F_GETFL);if(flags<0||fcntl(pipefd[1],F_SETFL,flags&~O_NONBLOCK))_exit(126);
            int nullfd=open("/dev/null",O_RDWR);if(nullfd<0||dup2(nullfd,0)<0||dup2(pipefd[1],1)<0||dup2(nullfd,2)<0)_exit(126);
            if(nullfd>2)close(nullfd);if(pipefd[1]>2)close(pipefd[1]);
            char exe[]="/system/bin/iptables",w[]="-w",one[]="1",t[]="-t",nat[]="nat",s[]="-S",path[]="PATH=/system/bin";
            char* argv[]={exe,w,one,t,nat,s,nullptr};char* env[]={path,nullptr};execve(exe,argv,env);_exit(127);
        }
        close(pipefd[1]);std::string text;bool ok=true,eof=false,reaped=false;int status=0;
        auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
        while(ok&&!(eof&&reaped)){
            char buffer[4096];ssize_t n=read(pipefd[0],buffer,sizeof(buffer));
            if(n>0){text.append(buffer,size_t(n));if(text.size()>kMaxSnapshot)ok=false;}
            else if(n==0)eof=true;else if(errno!=EINTR&&errno!=EAGAIN)ok=false;
            if(!reaped){pid_t p=waitpid(child,&status,WNOHANG);if(p==child)reaped=true;else if(p<0&&errno!=EINTR)ok=false;}
            if(std::chrono::steady_clock::now()>=deadline){ok=false;break;}
            if(!eof){pollfd p{pipefd[0],POLLIN|POLLHUP,0};poll(&p,1,10);}else if(!reaped)poll(nullptr,0,10);
        }
        close(pipefd[0]);
        if(!reaped){kill(child,SIGKILL);for(int i=0;i<100;++i){if(waitpid(child,&status,WNOHANG)==child){reaped=true;break;}poll(nullptr,0,10);}}
        uint64_t after=0;return ok&&reaped&&WIFEXITED(status)&&WEXITSTATUS(status)==0&&namespace_identity(ns_,after)&&ns==after&&parse(text,scope,ns,out);
    }
    Result run(Op op,const Scope& scope,size_t index){
        uint64_t ns=0;if(!namespace_identity(ns_,ns)||!trusted_platform())return Result::Failed;
        // Recovery cannot install, flush, or invoke arbitrary argument vectors.
        if(op!=Op::Detach&&op!=Op::DeleteRedirect&&op!=Op::DeleteExclude&&op!=Op::DeleteChain)return Result::Failed;
        PosixExecutor executor;return executor.run(op,scope,index);
    }
};
// Independent of journal contents: pinned namespace and platform checks plus a
// fresh complete table comparison immediately before EACH delete and afterwards.
// This detects interference but cannot exclude an external root writer's TOCTOU.
// Boot binding is separate from legacy schema1/2 and MUST be persisted before
// the initial ownership record, never synthesized while old rules exist.
class BootEvidence {
    int dir_=-1;
    static bool regular(int fd){struct stat s{};return fd>=0&&fstat(fd,&s)==0&&S_ISREG(s.st_mode)&&s.st_uid==0&&s.st_nlink==1&&(s.st_mode&07777)==0600;}
    static std::string name(const Record& r){return "boot-"+r.scope.session+"-"+r.nonce;}
    static Bytes identity(Record r){r.steps.clear();auto b=encode(r);auto h=sha256(b);return Bytes(h.begin(),h.end());}
    static bool current(std::string& boot){std::ifstream in("/proc/sys/kernel/random/boot_id");std::string extra;if(!std::getline(in,boot)||boot.size()!=36||std::getline(in,extra))return false;for(size_t i=0;i<36;++i){char c=boot[i];if(i==8||i==13||i==18||i==23){if(c!='-')return false;}else if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;}return true;}
public:
    BootEvidence(){dir_=open("/data/adb/netcap-route-journal",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);struct stat s{};if(dir_>=0&&(fstat(dir_,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=0||(s.st_mode&07777)!=0700)){close(dir_);dir_=-1;}}
    ~BootEvidence(){if(dir_>=0)close(dir_);}
    bool matches(const Record& r){
        std::string boot;if(dir_<0||!current(boot))return false;int fd=openat(dir_,name(r).c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        if(!regular(fd)){if(fd>=0)close(fd);return false;}unsigned char buf[101];ssize_t n=read(fd,buf,sizeof(buf));close(fd);if(n!=100)return false;
        Bytes b(buf,buf+n),body(b.begin(),b.end()-32);auto sum=sha256(body);auto id=identity(r);
        return std::equal(sum.begin(),sum.end(),b.end()-32)&&std::equal(id.begin(),id.end(),b.begin())&&std::equal(boot.begin(),boot.end(),b.begin()+32);
    }
    bool create(const Record& r){
        std::string boot;if(dir_<0||!r.steps.empty()||!current(boot)||encode(r).empty())return false;
        // Bound retained evidence, ledgers and crash temps. Never prune unknown files.
        int scan=openat(dir_,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);if(scan<0)return false;
        DIR* entries=fdopendir(scan);if(!entries){close(scan);return false;}size_t count=0;bool bounded=true;
        errno=0;while(dirent* entry=readdir(entries)){if(std::strcmp(entry->d_name,".")&&std::strcmp(entry->d_name,"..")&&++count>=256){bounded=false;break;}}if(errno)bounded=false;closedir(entries);if(!bounded)return false;
        // Random session+nonce filename is immutable. Never replace an old binding.
        struct stat old{};if(fstatat(dir_,name(r).c_str(),&old,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT)return false;
        Bytes b=identity(r);b.insert(b.end(),boot.begin(),boot.end());auto h=sha256(b);b.insert(b.end(),h.begin(),h.end());
        std::string random;if(!random_hex(random,16))return false;std::string temp=".boot-"+random;
        int fd=openat(dir_,temp.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600);if(fd<0)return false;
        bool ok=regular(fd);size_t off=0;while(ok&&off<b.size()){ssize_t n=write(fd,b.data()+off,b.size()-off);if(n<0&&errno==EINTR)continue;if(n<=0){ok=false;break;}off+=size_t(n);}
        if(ok)ok=fsync(fd)==0;close(fd);if(ok)ok=linkat(dir_,temp.c_str(),dir_,name(r).c_str(),0)==0;
        // Remove only this newly-created temp link; target remains private single-link.
        if(ok)ok=unlinkat(dir_,temp.c_str(),0)==0;if(ok)ok=fsync(dir_)==0;return ok;
    }
};
struct RootGuard {
    int pinned;
    bool authorize_ownership(const Record& r,const Snapshot& s){if(!s.owned.chain&&s.owned.rules.empty()&&s.owned.references.empty())return true;BootEvidence boot;return boot.matches(r);}
    template<class Executor> bool verify(Executor& exec,const Record& r,const Snapshot& expected){
        uint64_t ns=0;Snapshot actual;
        return trusted_platform()&&namespace_identity(pinned,ns)&&ns==r.netns&&exec.snapshot(r.scope,actual)&&actual==expected;
    }
};
struct Progress { size_t start=0,done=0;bool pending=false; };
inline Bytes fingerprint(const Record& r){auto bytes=encode(r);if(bytes.empty())return {};auto h=sha256(bytes);return Bytes(h.begin(),h.end());}
// Sidecar is bound to the entire ORIGINAL canonical journal (nonce, scope, steps,
// schema2 destination and digest). No speculative completion of the install plan.
class DurableLedger {
    int dir_=-1;bool poisoned_=false;
    static bool private_file(int fd){struct stat s{};return fd>=0&&fstat(fd,&s)==0&&S_ISREG(s.st_mode)&&s.st_uid==0&&s.st_nlink==1&&(s.st_mode&07777)==0600;}
    static std::string name(const Record& r){std::string text="recovery-";for(unsigned char c:fingerprint(r)){text+="0123456789abcdef"[c>>4];text+="0123456789abcdef"[c&15];}return text;}
public:
    DurableLedger(){dir_=open("/data/adb/netcap-route-journal",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);struct stat s{};
        if(dir_>=0&&(fstat(dir_,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=0||(s.st_mode&07777)!=0700)){close(dir_);dir_=-1;}}
    ~DurableLedger(){if(dir_>=0)close(dir_);}
    // 0 absent, 1 valid, -1 unsafe/corrupt. Never overwrite an unknown sidecar.
    int load(const Record& r,Progress& p){
        if(dir_<0||poisoned_)return -1;int fd=openat(dir_,name(r).c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        if(fd<0)return errno==ENOENT?0:-1;if(!private_file(fd)){close(fd);return -1;}
        unsigned char buf[100];ssize_t n=read(fd,buf,sizeof(buf));close(fd);if(n!=80)return -1;
        Bytes b(buf,buf+n),body(b.begin(),b.end()-32);auto sum=sha256(body);auto id=fingerprint(r);
        if(id.size()!=32||!std::equal(sum.begin(),sum.end(),b.end()-32)||!std::equal(id.begin(),id.end(),b.begin()+4)||std::memcmp(b.data(),"NCR1",4))return -1;
        if(b[36]>plan().size()||b[37]>plan().size()||b[38]>1)return -1;
        for(size_t i=39;i<48;++i)if(b[i])return -1;p={b[36],b[37],bool(b[38])};return 1;
    }
    bool store(const Record& r,const Progress& p){
        if(dir_<0||poisoned_||p.start>plan().size()||p.done>plan().size())return false;
        Progress old;int loaded=load(r,old);if(loaded<0)return false;
        Bytes id=fingerprint(r);if(id.size()!=32)return false;Bytes b={'N','C','R','1'};b.insert(b.end(),id.begin(),id.end());
        b.push_back(static_cast<unsigned char>(p.start));b.push_back(static_cast<unsigned char>(p.done));b.push_back(p.pending);b.resize(48,0);auto h=sha256(b);b.insert(b.end(),h.begin(),h.end());
        std::string nonce;if(!random_hex(nonce,16))return false;std::string temp=".recover-"+nonce;
        int fd=openat(dir_,temp.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600);if(fd<0)return false;
        poisoned_=true;bool ok=private_file(fd);size_t off=0;
        while(ok&&off<b.size()){ssize_t n=write(fd,b.data()+off,b.size()-off);if(n<0&&errno==EINTR)continue;if(n<=0){ok=false;break;}off+=size_t(n);}
        if(ok)ok=fsync(fd)==0;close(fd);
        if(ok)ok=renameat(dir_,temp.c_str(),dir_,name(r).c_str())==0;
        if(ok)ok=fsync(dir_)==0;if(ok)poisoned_=false;return ok;
    }
};
inline bool state_at(const Record& r,size_t count,RuleSnapshot& s){
    auto p=plan();if(count>p.size())return false;s={true,false,r.netns,{},{}};
    for(size_t i=0;i<count;++i)if(!advance(s,r.scope,p[i]))return false;return true;
}
inline std::vector<Step> cleanup(const RuleSnapshot& state,const Scope& scope){
    RuleSnapshot s=state;std::vector<Step> out;
    if(!s.references.empty()){Step st{Op::Detach};if(!advance(s,scope,st))return {};out.push_back(st);}
    if(!s.rules.empty()&&s.rules.back()==rule(Op::Redirect,scope,0)){Step st{Op::DeleteRedirect};if(!advance(s,scope,st))return {};out.push_back(st);}
    while(!s.rules.empty()){size_t i=s.rules.size()-1;if(i>=exclusions().size())return {};Step st{Op::DeleteExclude,i};if(!advance(s,scope,st))return {};out.push_back(st);}
    if(s.chain){Step st{Op::DeleteChain};if(!advance(s,scope,st))return {};out.push_back(st);}return out;
}
template<class Store,class Executor,class Ledger,class Guard>
Outcome recover(Store& store,Executor& exec,Ledger& ledger,Guard& guard,const Record& original){
    RuleSnapshot before;if(!expected(original,before,true)||encode(original).empty())return Outcome::Quarantine;
    Snapshot actual;if(!exec.snapshot(original.scope,actual))return Outcome::Quarantine;
    if(actual.owned.netns!=original.netns){
        // Schema1/2 did not persist boot ID. A different namespace is never proof
        // that the old one is clean. Preserve the old journal and block activation.
        return !actual.owned.chain&&actual.owned.rules.empty()&&actual.owned.references.empty()?Outcome::CurrentAbsentOldUnverified:Outcome::Quarantine;
    }
    if(!guard.authorize_ownership(original,actual))return Outcome::Quarantine;
    Progress progress;int loaded=ledger.load(original,progress);if(loaded<0)return Outcome::Quarantine;
    if(!loaded){
        size_t count=original.steps.size();bool pending=count&&!original.steps.back().committed;if(pending)--count;
        RuleSnapshot first;if(!state_at(original,count,first))return Outcome::Quarantine;
        if(actual.owned==first)progress.start=count;
        else {RuleSnapshot second;if(!pending||!state_at(original,count+1,second)||!(actual.owned==second))return Outcome::Quarantine;progress.start=count+1;}
        if(!guard.verify(exec,original,actual)||!ledger.store(original,progress))return Outcome::Quarantine;
    }
    // Ledger start must be one of the ORIGINAL journal's permitted before/after
    // states. A valid digest does not authorize an arbitrary install prefix.
    size_t count=original.steps.size();bool uncertain=count&&!original.steps.back().committed;if(uncertain)--count;
    if(progress.start!=count&&(!uncertain||progress.start!=count+1))return Outcome::Quarantine;
    RuleSnapshot state;if(!state_at(original,progress.start,state))return Outcome::Quarantine;
    auto deletes=cleanup(state,original.scope);
    if(state.chain&&deletes.empty())return Outcome::Quarantine;
    if(progress.done>deletes.size()||(progress.pending&&progress.done>=deletes.size()))return Outcome::Quarantine;
    for(size_t i=0;i<progress.done;++i)if(!advance(state,original.scope,deletes[i]))return Outcome::Quarantine;
    if(progress.pending){
        RuleSnapshot after=state;if(!advance(after,original.scope,deletes[progress.done]))return Outcome::Quarantine;
        if(actual.owned==after){state=after;++progress.done;progress.pending=false;if(!ledger.store(original,progress))return Outcome::Quarantine;}
        else if(!(actual.owned==state))return Outcome::Quarantine;
    }else if(!(actual.owned==state))return Outcome::Quarantine;
    Snapshot baseline=actual;baseline.owned=state;
    for(size_t i=progress.done;i<deletes.size();++i){
        if(!guard.verify(exec,original,baseline))return Outcome::Quarantine;
        progress.pending=true;if(!ledger.store(original,progress))return Outcome::Quarantine;
        // Recheck after persistence too: disk IO may have taken arbitrarily long.
        if(!guard.verify(exec,original,baseline))return Outcome::Quarantine;
        const Step st=deletes[i];RuleSnapshot after=state;if(!advance(after,original.scope,st))return Outcome::Quarantine;
        Result result=exec.run(st.op,original.scope,st.index);baseline.owned=after;
        if(st.op==Op::Detach)baseline.reference_positions.clear();
        if(result!=Result::Success||!guard.verify(exec,original,baseline))return Outcome::Quarantine;
        state=after;progress.done=i+1;progress.pending=false;if(!ledger.store(original,progress))return Outcome::Quarantine;
    }
    if(state.chain||!state.rules.empty()||!state.references.empty()||!guard.verify(exec,original,baseline))return Outcome::Quarantine;
    Record clean=original;clean.steps=plan();for(auto& st:clean.steps)st.committed=true;
    // Only observed actual absence authorizes this canonical terminal record.
    if(!store.store(clean))return Outcome::Quarantine;return Outcome::Clean;
}
} // namespace netcap_route_recovery
