#pragma once
// Dedicated Android controller. The app accepts flows; this process only retains the
// attested listener and owns a bounded fixed-scope routing transaction in its child.
#include "route_journal.h"
#include "route_recovery.h"
#include "route_socket_identity.h"
#include "route_auto_frame_candidate.h"
#include <sys/un.h>
#include <limits.h>
#include <signal.h>

namespace netcap_route_controller {
using namespace netcap_route_runtime;
using netcap_socket_identity::Fd;
constexpr size_t kFrameSize = 52; // NCRC, version, nonce[32], target UID, target port (big endian)
// V2 is intentionally non-operational until Android real-flow, bypass, lifecycle,
// namespace recovery, concurrency and failure-cleanup checks all pass.
constexpr bool kAutomaticRouteEnabled = false;
inline uint32_t be32(const unsigned char* p) { return uint32_t(p[0])<<24|uint32_t(p[1])<<16|uint32_t(p[2])<<8|p[3]; }
inline bool decode(const unsigned char* b, size_t n, const std::string& nonce, Scope& s) {
    if (kAutomaticRouteEnabled && netcap_route_auto_candidate::decode(b,n,nonce,s)) return true;
    if(n!=kFrameSize || std::memcmp(b,"NCRC",4) || be32(b+4)!=1 || nonce.size()!=32 ||
       std::memcmp(b+8,nonce.data(),32)) return false;
    s.target_uid=be32(b+40);s.target_port=be32(b+44);
    in_addr ip{};std::memcpy(&ip.s_addr,b+48,4);char text[INET_ADDRSTRLEN]{};
    if(!inet_ntop(AF_INET,&ip,text,sizeof(text)))return false;s.destination=text;
    return s.target_uid>=10000 && s.target_uid<=19999 && s.target_uid!=s.proxy_uid && s.target_port>0 && s.target_port<=65535;
}
inline bool private_meta(int fd, uid_t uid, bool dir) {
    struct stat s{};return fd>=0 && fstat(fd,&s)==0 && s.st_uid==uid &&
      (dir ? S_ISDIR(s.st_mode) && (s.st_mode&0777)==0700 : S_ISREG(s.st_mode) && s.st_nlink==1 && (s.st_mode&0777)==0600);
}
inline bool app_process(pid_t pid, uid_t uid) {
    std::string base="/proc/"+std::to_string(pid);
    struct stat proc{};if(stat(base.c_str(),&proc) || proc.st_uid!=uid)return false;
    char exe[PATH_MAX]{};ssize_t n=readlink((base+"/exe").c_str(),exe,sizeof(exe)-1);
    if(n<=0)return false;
    std::string path(exe,size_t(n));
    if(path!="/system/bin/app_process64" && path!="/system/bin/app_process32")return false;
    std::ifstream cmd(base+"/cmdline",std::ios::binary);std::string name;std::getline(cmd,name,'\0');
    if(name!="io.github.netcap.app" && name.rfind("io.github.netcap.app:",0)!=0)return false;
    std::ifstream status(base+"/status");std::string line;bool found=false;
    while(std::getline(status,line))if(line.rfind("Uid:",0)==0){std::istringstream in(line.substr(4));unsigned a,b,c,d;
      if(!(in>>a>>b>>c>>d)||a!=uid||b!=uid||c!=uid||d!=uid)return false;found=true;}
    return found;
}
inline bool secret(const std::string& name, uid_t uid, std::string& nonce) {
    // Fixed canonical package path: caller UID/PID numbers alone confer no authority.
    Fd data(open("/data/user/0/io.github.netcap.app",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    struct stat ds{};if(data.get()<0||fstat(data.get(),&ds)||ds.st_uid!=uid||(ds.st_mode&0002)||((ds.st_mode&0020)&&ds.st_gid!=uid))return false;
    Fd files(openat(data.get(),"files",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    struct stat fs{};if(files.get()<0||fstat(files.get(),&fs)||fs.st_uid!=uid||(fs.st_mode&0002)||((fs.st_mode&0020)&&fs.st_gid!=uid))return false;
    Fd dir(openat(files.get(),"route-controller",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    if(!private_meta(dir.get(),uid,true))return false;
    Fd fd(openat(dir.get(),name.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
    if(!private_meta(fd.get(),uid,false))return false;
    char b[33];ssize_t n=read(fd.get(),b,sizeof(b));if(n!=32)return false;
    nonce.assign(b,32);return netcap_route_journal::hex(nonce,32);
}
inline bool send_status(int fd,const char* text) {
    size_t length=std::strlen(text),off=0;
    while(off<length){ssize_t n=send(fd,text+off,length-off,MSG_NOSIGNAL);if(n<0&&errno==EINTR)continue;if(n<=0)return false;off+=size_t(n);}return true;
}
inline bool listener_tuple(int fd,sockaddr_in& normalized,bool& ipv6) {
    using namespace netcap_socket_identity;
    if(!socket_int(fd,SO_TYPE,SOCK_STREAM)||!socket_int(fd,SO_ACCEPTCONN,1)||!socket_int(fd,SO_PROTOCOL,IPPROTO_TCP))return false;
    sockaddr_storage address{};socklen_t n=sizeof(address);
    if(getsockname(fd,reinterpret_cast<sockaddr*>(&address),&n))return false;
    if(address.ss_family==AF_INET&&n==sizeof(sockaddr_in)){
        normalized=*reinterpret_cast<sockaddr_in*>(&address);ipv6=false;
        return ntohl(normalized.sin_addr.s_addr)==0x7f000001u;
    }
    if(address.ss_family!=AF_INET6||n!=sizeof(sockaddr_in6))return false;
    auto* v6=reinterpret_cast<sockaddr_in6*>(&address);
    const unsigned char expected[16]={0,0,0,0,0,0,0,0,0,0,255,255,127,0,0,1};
    if(std::memcmp(v6->sin6_addr.s6_addr,expected,16)||v6->sin6_scope_id)return false;
    normalized.sin_family=AF_INET;normalized.sin_addr.s_addr=htonl(0x7f000001u);normalized.sin_port=v6->sin6_port;ipv6=true;return true;
}
inline bool listener_table_owner(ino_t inode,uid_t expected,bool ipv6) {
    if(!ipv6)return netcap_socket_identity::table_owner(inode,expected);
    std::ifstream in("/proc/self/net/tcp6");unsigned rows=0,matches=0;size_t bytes=0;char bounded[1024];
    while(in.getline(bounded,sizeof(bounded))){
        bytes+=static_cast<size_t>(in.gcount());if(bytes>1024*1024||++rows>8192)return false;if(rows==1)continue;
        std::string line(bounded);
        std::istringstream row(line);std::vector<std::string> fields;std::string token;
        while(row>>token){if(fields.size()>=32)return false;fields.push_back(token);}if(fields.size()<10)return false;
        uint64_t row_inode=0,row_uid=0;
        auto number=[](const std::string& s,uint64_t& result){if(s.empty()||s.size()>20)return false;result=0;for(char c:s){if(c<'0'||c>'9'||result>(UINT64_MAX-unsigned(c-'0'))/10)return false;result=result*10+unsigned(c-'0');}return true;};
        if(!number(fields[9],row_inode)||!number(fields[7],row_uid))return false;
        if(row_inode==inode){if(row_uid!=expected||fields[3]!="0A")return false;++matches;}
    }
    return in.eof()&&!in.bad()&&matches==1;
}
struct Handshake { Fd listener; Scope scope; uint64_t cookie=0; };
inline bool receive_listener(int control,const ucred& peer,const std::string& nonce,Handshake& out) {
    unsigned char frame[kFrameSize]{};size_t off=0;std::vector<Fd> rights;bool saw_credentials=false;
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(off<sizeof(frame)){
      if(std::chrono::steady_clock::now()>=deadline)return false;
      pollfd p{control,POLLIN|POLLHUP,0};int ready=poll(&p,1,100);if(ready<0&&errno==EINTR)continue;if(ready<0)return false;if(!ready)continue;
      iovec io{frame+off,sizeof(frame)-off};alignas(cmsghdr) char ancillary[CMSG_SPACE(sizeof(ucred))+CMSG_SPACE(16*sizeof(int))]{};
      msghdr m{};m.msg_iov=&io;m.msg_iovlen=1;m.msg_control=ancillary;m.msg_controllen=sizeof(ancillary);
      ssize_t count=recvmsg(control,&m,MSG_CMSG_CLOEXEC|MSG_DONTWAIT);
      if(count<0&&(errno==EINTR||errno==EAGAIN))continue;
      bool invalid=count<=0 || (m.msg_flags&(MSG_TRUNC|MSG_CTRUNC));bool cred=false;
      for(cmsghdr* c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)){
        if(c->cmsg_len<CMSG_LEN(0)){invalid=true;continue;}size_t bytes=c->cmsg_len-CMSG_LEN(0);
        if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS){
          if(bytes%sizeof(int))invalid=true;
          for(size_t i=0;i<bytes/sizeof(int);++i){int fd;std::memcpy(&fd,CMSG_DATA(c)+i*sizeof(int),sizeof(fd));rights.emplace_back(fd);}
        }else if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS&&bytes==sizeof(ucred)&&!cred){
          ucred sender{};std::memcpy(&sender,CMSG_DATA(c),sizeof(sender));cred=true;
          if(sender.pid!=peer.pid||sender.uid!=peer.uid||sender.gid!=peer.gid)invalid=true;
        }else invalid=true;
      }
      if(invalid||!cred||rights.size()>1)return false;saw_credentials=true;off+=size_t(count);
    }
    out.scope.proxy_uid=peer.uid;
    if(!saw_credentials||rights.size()!=1||!decode(frame,sizeof(frame),nonce,out.scope))return false;
    int fd=rights[0].get();struct stat st{};sockaddr_in local{};bool ipv6=false;
    if(fstat(fd,&st)||!S_ISSOCK(st.st_mode)||st.st_uid!=peer.uid||!listener_tuple(fd,local,ipv6)||
       ntohs(local.sin_port)<1024||
       !netcap_socket_identity::cookie(fd,out.cookie)||!listener_table_owner(st.st_ino,peer.uid,ipv6))return false;
    out.scope.listener_port=ntohs(local.sin_port);out.scope.session="0000000000000000";
    if(!valid(out.scope)||!app_process(peer.pid,peer.uid))return false;
    out.listener=std::move(rights[0]);return true;
}
// DurableFile stores each intent before invoking the fixed PosixExecutor, and each
// success afterwards. Rollback after partial install leaves the pending journal in
// quarantine even if best-effort exact owned cleanup succeeds; never silently recover.
template<class Store,class Executor> class JournalExecutor {
    Store& store_;Executor& executor_;netcap_route_journal::Record& record_;
public:
    bool quarantined=false;
    JournalExecutor(Store& s,Executor& e,netcap_route_journal::Record& r):store_(s),executor_(e),record_(r){}
    Result run(Op op,const Scope& scope,size_t index=0){
      const auto plan=netcap_route_journal::plan();
      bool next=!quarantined&&record_.steps.size()<plan.size()&&plan[record_.steps.size()].op==op&&plan[record_.steps.size()].index==index;
      if(next){record_.steps.push_back({op,index,false});if(!store_.store(record_)){quarantined=true;return Result::Indeterminate;}}
      else quarantined=true;
      // Cleanup only targets this process's successful CREATE; Transaction owns that proof.
      Result result=executor_.run(op,scope,index);
      if(next&&result==Result::Success){auto committed=record_;committed.steps.back().committed=true;
        if(store_.store(committed))record_=std::move(committed);else{quarantined=true;return Result::Indeterminate;}}
      else if(result!=Result::Success)quarantined=true;
      return result;
    }
};
template<class Transaction> bool monitor(int fd,const ucred& peer,Transaction& tx,
        std::chrono::milliseconds heartbeat=std::chrono::seconds(5)) {
    auto deadline=std::chrono::steady_clock::now()+heartbeat;std::string pending;
    for(;;){
      if(std::chrono::steady_clock::now()>=deadline)break;
      pollfd p{fd,POLLIN|POLLHUP,0};int ready=poll(&p,1,100);if(ready<0&&errno==EINTR)continue;if(ready<0||p.revents&(POLLERR|POLLNVAL))break;if(!ready)continue;
      char b[4];iovec io{b,sizeof(b)};alignas(cmsghdr) char aux[CMSG_SPACE(sizeof(ucred))+CMSG_SPACE(16*sizeof(int))]{};
      msghdr m{};m.msg_iov=&io;m.msg_iovlen=1;m.msg_control=aux;m.msg_controllen=sizeof(aux);
      ssize_t n=recvmsg(fd,&m,MSG_CMSG_CLOEXEC|MSG_DONTWAIT);if(n<0&&(errno==EAGAIN||errno==EINTR))continue;
      bool valid_message=n>0&&!(m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)),cred=false;
      for(cmsghdr* c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)){
        if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS&&c->cmsg_len==CMSG_LEN(sizeof(ucred))&&!cred){
          ucred s{};std::memcpy(&s,CMSG_DATA(c),sizeof(s));cred=true;if(s.pid!=peer.pid||s.uid!=peer.uid||s.gid!=peer.gid)valid_message=false;
        }else{valid_message=false;if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len>=CMSG_LEN(0)){
          size_t count=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);for(size_t i=0;i<count;++i){int received;std::memcpy(&received,CMSG_DATA(c)+i*sizeof(int),sizeof(int));close(received);}}}
      }
      if(!valid_message||!cred)break;pending.append(b,size_t(n));if(pending.size()<4)continue;
      if(pending=="STOP")break;if(pending!="PING")break;pending.clear();deadline=std::chrono::steady_clock::now()+heartbeat;
    }
    return tx.cleanup();
}
inline bool provision_journal() {
    // Create only the final fixed directory beneath verified root-owned parents.
    Fd dir(open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    struct stat parent{};
    if(dir.get()<0||fstat(dir.get(),&parent)||parent.st_uid!=0||(parent.st_mode&0022))return false;
    dir=Fd(openat(dir.get(),"data",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    if(dir.get()<0||fstat(dir.get(),&parent)||!S_ISDIR(parent.st_mode)||
       (parent.st_uid!=0&&parent.st_uid!=1000)||(parent.st_mode&0002)||
       ((parent.st_mode&0020)&&parent.st_gid!=1000&&parent.st_gid!=0))return false;
    dir=Fd(openat(dir.get(),"adb",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    struct stat st{};
    if(dir.get()<0||fstat(dir.get(),&st)||!S_ISDIR(st.st_mode)||st.st_uid!=0||(st.st_mode&0022))return false;
    if(mkdirat(dir.get(),"netcap-route-journal",0700)!=0&&errno!=EEXIST)return false;
    Fd journal(openat(dir.get(),"netcap-route-journal",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    return private_meta(journal.get(),0,true)&&fsync(dir.get())==0;
}
inline int run(int argc,char** argv) {
#ifndef __ANDROID__
    (void)argc;(void)argv;return netcap_route::blocked("controller","android_required");
#else
    uint32_t uid=0,pid=0;
    if(argc!=5||!netcap_route_journal::hex(argv[2],32)||!netcap_route::decimal(argv[3],10000,19999,uid)||
       !netcap_route::decimal(argv[4],1,INT_MAX,pid)||getuid()!=0||geteuid()!=0)
      return netcap_route::blocked("controller","invalid_android_caller");
    std::string enforcing;std::ifstream se("/sys/fs/selinux/enforce");std::getline(se,enforcing);
    std::string nonce;if(enforcing!="1"||!app_process(pid,uid)||!secret(argv[2],uid,nonce))
      return netcap_route::blocked("controller","selinux_or_app_identity_or_private_nonce_rejected");
    Fd control(socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0));int yes=1;
    if(control.get()<0||setsockopt(control.get(),SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)))return 78;
    sockaddr_un address{};address.sun_family=AF_UNIX;std::string name="netcap.route."+std::string(argv[2]);
    std::memcpy(address.sun_path+1,name.data(),name.size());
    if(connect(control.get(),reinterpret_cast<sockaddr*>(&address),offsetof(sockaddr_un,sun_path)+1+name.size()))return 78;
    ucred peer{};socklen_t length=sizeof(peer);
    if(getsockopt(control.get(),SOL_SOCKET,SO_PEERCRED,&peer,&length)||length!=sizeof(peer)||peer.uid!=uid||peer.pid!=static_cast<pid_t>(pid)||peer.gid!=uid){send_status(control.get(),"REJECTED peer\n");return 78;}
    Handshake handshake;if(!receive_listener(control.get(),peer,nonce,handshake)){send_status(control.get(),"REJECTED listener\n");return 78;}
    // Fork BEFORE lock acquisition, journal ownership, or firewall mutation. The
    // independent child owns all of them and watches the actual app socket directly.
    pid_t watchdog=fork();if(watchdog<0){send_status(control.get(),"REJECTED fork\n");return 78;}
    if(watchdog>0){control=Fd();handshake.listener=Fd();int status=0;while(waitpid(watchdog,&status,0)<0){if(errno!=EINTR)return 78;}return WIFEXITED(status)?WEXITSTATUS(status):78;}
    signal(SIGTERM,SIG_IGN);signal(SIGINT,SIG_IGN);signal(SIGPIPE,SIG_IGN);
    ExclusiveLock lock;if(!lock.acquire()){send_status(control.get(),"REJECTED lock\n");_exit(78);}
    if(!provision_journal()){send_status(control.get(),"REJECTED unsafe_journal_directory\n");_exit(78);}
    auto store=netcap_route_journal::DurableFile::production();
    if(!store.ready()){send_status(control.get(),"REJECTED journal_directory_requires_root_private_provisioning\n");_exit(78);}
    Fd netns(open("/proc/self/ns/net",O_RDONLY|O_CLOEXEC));struct stat ns{};
    if(netns.get()<0||fstat(netns.get(),&ns)){send_status(control.get(),"QUARANTINE namespace_pin_failed\n");_exit(78);}
    const char* journal="/data/adb/netcap-route-journal/ownership.v1";struct stat old{};
    if(lstat(journal,&old)==0){
      netcap_route_journal::Record previous;
      if(!store.load(previous)){send_status(control.get(),"QUARANTINE invalid_ownership_journal\n");_exit(78);}
      netcap_route_recovery::RootExecutor recovery_executor(netns.get());
      netcap_route_recovery::RootGuard recovery_guard{netns.get()};
      netcap_route_recovery::DurableLedger recovery_ledger;
      auto recovered=netcap_route_recovery::recover(store,recovery_executor,recovery_ledger,recovery_guard,previous);
      if(recovered!=netcap_route_recovery::Outcome::Clean){
        send_status(control.get(),recovered==netcap_route_recovery::Outcome::CurrentAbsentOldUnverified?
          "QUARANTINE current_absent_old_namespace_unverified\n":"QUARANTINE recovery_rejected_or_uncertain\n");_exit(78);}
    }else if(errno!=ENOENT){send_status(control.get(),"QUARANTINE unreadable_journal\n");_exit(78);}
    netcap_route_journal::Record record;
    netcap_route_recovery::BootEvidence boot_evidence;
    if(!netcap_route_journal::new_record(handshake.scope,ns.st_ino,record)||!boot_evidence.create(record)||!store.store(record)){
      send_status(control.get(),"QUARANTINE initial_journal_failed\n");_exit(78);}
    PosixExecutor raw;JournalExecutor<decltype(store),PosixExecutor> executor(store,raw,record);
    Transaction<decltype(executor)> tx(executor,record.scope);
    bool installed=tx.install();
    if(installed&&!send_status(control.get(),"ACTIVE\n"))installed=false;
    bool cleaned=installed?monitor(control.get(),peer,tx):tx.cleanup();
    bool certain=cleaned&&!executor.quarantined&&!tx.uncertain;
    send_status(control.get(),certain?"CLEAN\n":"QUARANTINE cleanup_or_journal_uncertain\n");_exit(certain?0:78);
#endif
}
} // namespace netcap_route_controller
