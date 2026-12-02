#pragma once
// Standalone safety foundation. NOT wired to core/watchdog/PosixExecutor.
#include "route_runtime.h"
#include <array>
#include <functional>
#include <sys/random.h>
#include <stdexcept>

namespace netcap_route_journal {
using namespace netcap_route_runtime;
using Bytes = std::vector<unsigned char>;
// SHA-256 detects accidental corruption, NOT authentication against root or rollback.
inline std::array<unsigned char, 32> sha256(Bytes b) {
    static constexpr uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    auto r=[](uint32_t x,int n){return (x>>n)|(x<<(32-n));};
    uint64_t bits=uint64_t(b.size())*8; b.push_back(128);
    while (b.size()%64!=56) b.push_back(0);
    for(int i=7;i>=0;--i) b.push_back(static_cast<unsigned char>(bits>>(i*8)));
    uint32_t h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    for(size_t p=0;p<b.size();p+=64){
        uint32_t w[64];
        for(int i=0;i<16;++i) w[i]=(uint32_t(b[p+4*i])<<24)|(uint32_t(b[p+4*i+1])<<16)|(uint32_t(b[p+4*i+2])<<8)|b[p+4*i+3];
        for(int i=16;i<64;++i) w[i]=w[i-16]+(r(w[i-15],7)^r(w[i-15],18)^(w[i-15]>>3))+w[i-7]+(r(w[i-2],17)^r(w[i-2],19)^(w[i-2]>>10));
        uint32_t a=h[0],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],z=h[7],v=h[1];
        for(int i=0;i<64;++i){uint32_t t=z+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+k[i]+w[i];
            uint32_t u=(r(a,2)^r(a,13)^r(a,22))+((a&v)^(a&c)^(v&c));
            z=g;g=f;f=e;e=d+t;d=c;c=v;v=a;a=t+u;}
        uint32_t q[8]={a,v,c,d,e,f,g,z}; for(int i=0;i<8;++i) h[i]+=q[i];
    }
    std::array<unsigned char,32> out{};
    for(int i=0;i<32;++i) out[i]=static_cast<unsigned char>(h[i/4]>>(24-8*(i%4)));
    return out;
}
inline bool hex(const std::string& s,size_t n){
    if(s.size()!=n) return false;
    for(char c:s) if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return false;
    return true;
}
inline bool random_hex(std::string& out,size_t bytes){
    unsigned char data[32]; if(bytes>sizeof(data)) return false;
    size_t n=0; while(n<bytes){ssize_t r=getrandom(data+n,bytes-n,0); if(r<0&&errno==EINTR) continue; if(r<=0)return false;n+=size_t(r);}
    out.clear(); for(size_t i=0;i<bytes;++i){out+="0123456789abcdef"[data[i]>>4];out+="0123456789abcdef"[data[i]&15];}return true;
}
struct Step { Op op; size_t index=0; bool committed=false; };
struct Record { Scope scope; std::string nonce; uint64_t netns=0; std::vector<Step> steps; };
inline bool new_record(Scope scope,uint64_t trusted_netns,Record& output){
    // Ignore any caller-supplied session: new sessions and ownership nonce come from
    // kernel randomness. trusted_netns must come from a pinned namespace FD adapter.
    if(!random_hex(scope.session,8))return false;
    Record r;r.scope=std::move(scope);r.netns=trusted_netns;
    if(!valid(r.scope)||!trusted_netns||!random_hex(r.nonce,32))return false;
    output=std::move(r);return true;
}
struct RuleSnapshot {
    // A future trusted adapter must enumerate ALL rules and inbound references, preserve
    // order/duplicates, reject parse ambiguity and pin the actual netns identity.
    bool complete=false, chain=false; uint64_t netns=0;
    std::vector<std::vector<std::string>> rules, references;
    bool operator==(const RuleSnapshot& b)const{return complete&&b.complete&&chain==b.chain&&netns==b.netns&&rules==b.rules&&references==b.references;}
};
inline std::vector<std::string> rule(Op op,const Scope& s,size_t i){
    auto a=command(op,s,i); if(a.size()<7)return {}; return {a.begin()+6,a.end()};
}
inline bool advance(RuleSnapshot& s,const Scope& scope,const Step& st){
    auto token=rule(st.op,scope,st.index);
    if(st.op!=Op::Exclude&&st.op!=Op::DeleteExclude&&st.index!=0)return false;
    if(token.empty()) return false;
    switch(st.op){
    case Op::Create: if(s.chain||!s.rules.empty()||!s.references.empty())return false;s.chain=true;break;
    case Op::Exclude: case Op::Redirect:
        if(!s.chain||!s.references.empty())return false;s.rules.push_back(token);break;
    case Op::Attach:
        if(!s.chain||!s.references.empty())return false;s.references.push_back(token);break;
    case Op::Detach:
        if(s.references!=std::vector<std::vector<std::string>>{token})return false;s.references.clear();break;
    case Op::DeleteRedirect: case Op::DeleteExclude:
        if(!s.chain||!s.references.empty()||s.rules.empty()||s.rules.back()!=token)return false;s.rules.pop_back();break;
    case Op::DeleteChain:
        if(!s.chain||!s.rules.empty()||!s.references.empty())return false;s.chain=false;break;
    }
    return true;
}
inline std::vector<Step> plan(){
    std::vector<Step> p{{Op::Create}};
    for(size_t i=0;i<exclusions().size();++i)p.push_back({Op::Exclude,i});
    p.push_back({Op::Redirect});p.push_back({Op::Attach});p.push_back({Op::Detach});p.push_back({Op::DeleteRedirect});
    for(size_t i=exclusions().size();i>0;--i)p.push_back({Op::DeleteExclude,i-1});
    p.push_back({Op::DeleteChain});return p;
}
inline bool expected(const Record& r,RuleSnapshot& state,bool allow_pending=false){
    if(!valid(r.scope)||!hex(r.nonce,64)||!r.netns)return false;
    auto p=plan();if(r.steps.size()>p.size())return false;
    state={true,false,r.netns,{}, {}};
    for(size_t i=0;i<r.steps.size();++i){const auto& s=r.steps[i];
        if(s.op!=p[i].op||s.index!=p[i].index)return false;
        if(!s.committed)return allow_pending&&i+1==r.steps.size();
        if(!advance(state,r.scope,s))return false;
    }return true;
}
inline void put(Bytes& b,uint64_t x,int n){for(int i=0;i<n;++i)b.push_back(static_cast<unsigned char>(x>>(i*8)));}
inline Bytes encode(const Record& r){
    RuleSnapshot s;if(!expected(r,s,true))return {};
    Bytes b;put(b,0x314a434e,4);put(b,r.scope.destination.empty()?1:2,4);put(b,0,4);
    for(uint32_t x:{r.scope.target_uid,r.scope.proxy_uid,r.scope.target_port,r.scope.listener_port})put(b,x,4);
    b.insert(b.end(),r.scope.session.begin(),r.scope.session.end());b.insert(b.end(),r.nonce.begin(),r.nonce.end());
    if(!r.scope.destination.empty()){in_addr ip{};if(inet_pton(AF_INET,r.scope.destination.c_str(),&ip)!=1)return {};const auto* p=reinterpret_cast<const unsigned char*>(&ip.s_addr);b.insert(b.end(),p,p+4);}
    put(b,r.netns,8);put(b,r.steps.size(),4);
    for(auto st:r.steps){put(b,unsigned(st.op),1);put(b,st.index,1);put(b,st.committed,1);}
    uint32_t length=uint32_t(b.size()+32);for(int i=0;i<4;++i)b[8+i]=static_cast<unsigned char>(length>>(8*i));
    auto h=sha256(b);b.insert(b.end(),h.begin(),h.end());return b;
}
inline bool decode(const Bytes& b,Record& output){
    if(b.size()<152||b.size()>4096)return false;
    Bytes body(b.begin(),b.end()-32);auto h=sha256(body);
    if(!std::equal(h.begin(),h.end(),b.end()-32))return false;
    size_t pos=0;auto get=[&](int n){uint64_t v=0;for(int i=0;i<n;++i)v|=uint64_t(b.at(pos++))<<(8*i);return v;};
    if(get(4)!=0x314a434e)return false;auto version=get(4);
    if((version!=1&&version!=2)||get(4)!=b.size()||(version==2&&b.size()<156))return false;
    Record r;r.scope.target_uid=get(4);r.scope.proxy_uid=get(4);r.scope.target_port=get(4);r.scope.listener_port=get(4);
    r.scope.session=std::string(b.begin()+pos,b.begin()+pos+16);pos+=16;
    r.nonce=std::string(b.begin()+pos,b.begin()+pos+64);pos+=64;
    if(version==2){in_addr ip{};std::memcpy(&ip.s_addr,b.data()+pos,4);pos+=4;char text[INET_ADDRSTRLEN]{};if(!inet_ntop(AF_INET,&ip,text,sizeof(text)))return false;r.scope.destination=text;}
    r.netns=get(8);auto count=get(4);
    if(count>plan().size()||pos+count*3+32!=b.size())return false;
    for(size_t i=0;i<count;++i){auto op=get(1),index=get(1),commit=get(1);if(op>7||commit>1)return false;r.steps.push_back({Op(op),size_t(index),bool(commit)});}
    RuleSnapshot s;if(!expected(r,s,true))return false;output=std::move(r);return true;
}
// Hook AFTER each boundary; exceptions simulate controller death (not real power failure).
using Hook=std::function<void(const char*)>;
class DurableFile {
    int dir_=-1; uid_t owner_=0; bool poisoned_=false;
    static bool directory(int fd,uid_t owner,bool private_dir){struct stat s{};return fd>=0&&fstat(fd,&s)==0&&S_ISDIR(s.st_mode)&&s.st_uid==owner&&s.st_nlink>=2&&((s.st_mode&07777)==0700||(!private_dir&&!(s.st_mode&07022)));}
    bool regular(int fd)const{struct stat s{};return fd>=0&&fstat(fd,&s)==0&&S_ISREG(s.st_mode)&&s.st_uid==owner_&&s.st_nlink==1&&(s.st_mode&07777)==0600;}
    explicit DurableFile(int fd,uid_t owner):dir_(fd),owner_(owner){}
public:
    DurableFile(const DurableFile&)=delete;DurableFile& operator=(const DurableFile&)=delete;
    ~DurableFile(){if(dir_>=0)close(dir_);}
    // Fixed production root-private directory, never supplied via CLI/env/journal.
    static DurableFile production(){
        if(getuid()!=0||geteuid()!=0)return DurableFile(-1,0);
        int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        for(const char* component:{"data","adb","netcap-route-journal"}){
            struct stat parent{};
            bool android_data = std::strcmp(component,"adb")==0 && fstat(fd,&parent)==0 && S_ISDIR(parent.st_mode) &&
                (parent.st_uid==0||parent.st_uid==1000) && !(parent.st_mode&0002) &&
                (!(parent.st_mode&0020)||parent.st_gid==0||parent.st_gid==1000);
            if(!directory(fd,0,false)&&!android_data){if(fd>=0)close(fd);return DurableFile(-1,0);}
            bool last=std::strcmp(component,"netcap-route-journal")==0;
            // Provisioning is deliberately separate: do not create/fix an untrusted tree.
            int next=openat(fd,component,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);close(fd);fd=next;
            if(last&&!directory(fd,0,true)){if(fd>=0)close(fd);return DurableFile(-1,0);}
        }
        if(flock(fd,LOCK_EX|LOCK_NB)!=0){close(fd);fd=-1;}return DurableFile(fd,0);
    }
#ifdef NETCAP_JOURNAL_TEST
    // ONLY tests: trusted pre-opened tempdir, simulated ownership; never production root.
    static DurableFile test_directory(int fd,uid_t owner){
        int copy=fcntl(fd,F_DUPFD_CLOEXEC,3);
        if(!directory(copy,owner,true)){if(copy>=0)close(copy);copy=-1;}
        return DurableFile(copy,owner);
    }
#endif
    bool ready()const{return dir_>=0&&!poisoned_&&directory(dir_,owner_,true);}
    bool load(Record& r){
        if(!ready())return false;
        int fd=openat(dir_,"ownership.v1",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        if(!regular(fd)){if(fd>=0)close(fd);return false;}
        Bytes b;unsigned char buf[512];bool ok=true;
        for(;;){ssize_t n=read(fd,buf,sizeof(buf));if(n<0&&errno==EINTR)continue;if(n<0){ok=false;break;}if(!n)break;b.insert(b.end(),buf,buf+n);if(b.size()>4096){ok=false;break;}}
        close(fd);return ok&&decode(b,r);
    }
    bool store(const Record& r,Hook hook={}){
        if(!ready())return false;Bytes b=encode(r);if(b.empty())return false;
        // Existing target must itself pass metadata checks; never overwrite symlink/hardlink.
        struct stat st{};
        if(fstatat(dir_,"ownership.v1",&st,AT_SYMLINK_NOFOLLOW)==0){
            int old=openat(dir_,"ownership.v1",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
            bool ok=regular(old);if(old>=0)close(old);if(!ok)return false;
        }else if(errno!=ENOENT)return false;
        std::string nonce;if(!random_hex(nonce,16))return false;std::string temp=".intent-"+nonce;
        int fd=openat(dir_,temp.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600);
        if(fd<0)return false;
        auto mark=[&](const char* phase){if(hook)hook(phase);};
        // On ANY failed/ambiguous persistence boundary this instance is poisoned.
        // Crash temps are intentionally ignored, never selected as recovery journals.
        try{
            poisoned_=true;mark("temp-created");if(!regular(fd)){close(fd);return false;}
            for(size_t off=0;off<b.size();){ssize_t n=write(fd,b.data()+off,1);if(n<0&&errno==EINTR)continue;if(n<=0){close(fd);return false;}off+=size_t(n);mark("write");}
            if(fsync(fd)!=0){close(fd);return false;}mark("file-fsync");close(fd);fd=-1;
            if(renameat(dir_,temp.c_str(),dir_,"ownership.v1")!=0)return false;mark("rename");
            if(fsync(dir_)!=0)return false;mark("dir-fsync");poisoned_=false;return true;
        }catch(...){if(fd>=0)close(fd);throw;}
    }
};
// Guard is an independent trusted authority: lock+namespace pin+exclusive rule mutation
// barrier and original provenance. Journal or a caller's boolean flag is NOT that authority.
// This component supplies NO production Guard implementation.
struct RejectGuard { bool authorize(const Record&,const RuleSnapshot&)const{return false;} };
template<class Store,class InjectedExecutor,class Guard> bool perform(
        Store& store,InjectedExecutor& exec,Guard& guard,Record& r,Step step,Hook hook={}){
    RuleSnapshot before;if(!expected(r,before)||!guard.authorize(r,before)||!(exec.snapshot(r.scope)==before))return false;
    auto p=plan();if(r.steps.size()>=p.size()||step.op!=p[r.steps.size()].op||step.index!=p[r.steps.size()].index)return false;
    RuleSnapshot after=before;if(!advance(after,r.scope,step))return false;
    step.committed=false;r.steps.push_back(step);
    if(!store.store(r))return false;
    if(hook)hook("intent-durable");
    Result result=exec.run(step.op,r.scope,step.index);
    if(hook)hook("operation-returned");
    if(result!=Result::Success||!guard.authorize(r,after)||!(exec.snapshot(r.scope)==after))return false;
    Record committed=r;committed.steps.back().committed=true;
    // Failed persistence leaves the caller pending as well: no in-memory bypass.
    if(!store.store(committed))return false;
    r=std::move(committed);
    if(hook)hook("commit-durable");return true;
}
template<class Store,class InjectedExecutor,class Guard> bool recover(Store& store,InjectedExecutor& exec,Guard& guard){
    Record r;if(!store.load(r))return false;
    RuleSnapshot state;if(!expected(r,state))return false; // ANY pending intent quarantines.
    if(!guard.authorize(r,state)||!(exec.snapshot(r.scope)==state))return false;
    const auto p=plan();const size_t installed=exclusions().size()+3;
    // Only full, observed installation is recoverable here. Partial installs remain quarantined.
    if(r.steps.size()<installed)return false;
    while(r.steps.size()<p.size()) if(!perform(store,exec,guard,r,p[r.steps.size()]))return false;
    return true;
}
} // namespace netcap_route_journal
