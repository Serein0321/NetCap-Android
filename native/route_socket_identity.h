#pragma once
// Independent Linux/Android evidence foundation. NO production/core readiness gate.
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <array>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <utility>

namespace netcap_socket_identity {
class Fd {
    int fd_ = -1;
public:
    explicit Fd(int fd = -1):fd_(fd) {}
    ~Fd() { if (fd_ >= 0) close(fd_); }
    Fd(const Fd&) = delete; Fd& operator=(const Fd&) = delete;
    Fd(Fd&& v) noexcept:fd_(v.release()) {}
    Fd& operator=(Fd&& v) noexcept { if(this!=&v) { if(fd_>=0)close(fd_);fd_=v.release(); } return *this; }
    int get() const { return fd_; }
    int release() { int f=fd_;fd_=-1;return f; }
};
// Call immediately after a TRUSTED fork, before reaping. Only a current unreaped
// direct child is accepted; pidfd anchors lifetime, PID is never persistent identity.
class ChildLease {
    Fd pidfd_; pid_t pid_ = -1;
public:
    explicit ChildLease(pid_t trusted_child) {
        siginfo_t info{};
        if(trusted_child<=0 || waitid(P_PID,trusted_child,&info,WEXITED|WNOHANG|WNOWAIT)!=0 || info.si_pid) return;
#ifdef SYS_pidfd_open
        pidfd_=Fd(static_cast<int>(syscall(SYS_pidfd_open,trusted_child,0)));
        if(pidfd_.get()>=0) pid_=trusted_child;
#endif
    }
    bool live() const {
        if(pidfd_.get()<0) return false;
        pollfd p{pidfd_.get(),POLLIN,0};
        siginfo_t info{};
        return poll(&p,1,0)==0 && waitid(P_PID,pid_,&info,WEXITED|WNOHANG|WNOWAIT)==0 && info.si_pid==0;
    }
    pid_t pid() const { return pid_; }
};
struct Frame {
    uint32_t magic = 0x4e435349; uint16_t version = 1; uint16_t kind = 1;
    std::array<uint8_t,16> nonce{};
};
static_assert(sizeof(Frame)==24,"fixed local wire frame");
struct Expect {
    uid_t uid=10002; gid_t gid=10002;
    uint32_t address=0x7f000001; uint16_t port=0;
    std::array<uint8_t,16> nonce{};
};
enum class Status { Rejected, ListenerEvidence, AcceptedFlowEvidence };
struct Evidence {
    Status status=Status::Rejected;
    uid_t inode_uid=static_cast<uid_t>(-1), table_uid=static_cast<uid_t>(-1);
    uint64_t cookie=0, listener_cookie=0; ino_t inode=0;
    sockaddr_in local{}, original{}; bool original_candidate=false;
    // Always false: neither a direct original-destination tuple nor cookie proves NAT attribution.
    bool redirect_attributed=false;
    // Ownership/liveness was checked only at receive, NOT at future accept calls.
    bool owner_live_at_receive_only=true;
};
inline bool channel(int f[2]) {
    if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,f))return false;
    int one=1;
    if(setsockopt(f[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one))) {close(f[0]);close(f[1]);f[0]=f[1]=-1;return false;}
    return true;
}
inline bool socket_int(int fd,int option,int value) {
    int actual=-1;socklen_t n=sizeof(actual);
    return getsockopt(fd,SOL_SOCKET,option,&actual,&n)==0 && n==sizeof(actual) && actual==value;
}
inline bool cookie(int fd,uint64_t& value) {
#ifdef SO_COOKIE
    socklen_t n=sizeof(value);
    return getsockopt(fd,SOL_SOCKET,SO_COOKIE,&value,&n)==0 && n==sizeof(value) && value!=0;
#else
    (void)fd;(void)value;return false; // Missing platform capability is NOT attested.
#endif
}
inline bool tcp4(int fd,bool listening,sockaddr_in& local) {
    int protocol=-1;socklen_t n=sizeof(protocol);
    socklen_t size=sizeof(local);
    int flags=fcntl(fd,F_GETFD);
    return fd>=0 && flags>=0 && (flags&FD_CLOEXEC)!=0 &&
        socket_int(fd,SO_TYPE,SOCK_STREAM) && socket_int(fd,SO_ACCEPTCONN,listening?1:0) &&
        getsockopt(fd,SOL_SOCKET,SO_PROTOCOL,&protocol,&n)==0 && n==sizeof(protocol) && protocol==IPPROTO_TCP &&
        getsockname(fd,reinterpret_cast<sockaddr*>(&local),&size)==0 && size==sizeof(local) && local.sin_family==AF_INET;
}
// Independent kernel TCP table owner, keyed by the retained FD's socket inode.
// /proc/self/net/tcp is this controller's netns, not an attacker-selected PID path.
inline bool table_owner(ino_t inode,uid_t expected) {
    std::ifstream in("/proc/self/net/tcp");
    unsigned matches=0,rows=0;size_t bytes=0;
    char bounded[1024];
    while(in.getline(bounded,sizeof(bounded))) {
        bytes+=static_cast<size_t>(in.gcount());
        if(bytes>1024*1024 || ++rows>8192)return false;
        if(rows==1)continue;
        std::istringstream row(bounded);std::vector<std::string> fields;std::string s;
        while(row>>s) {if(fields.size()>=32)return false;fields.push_back(s);}
        if(fields.size()<10)return false;
        auto decimal=[](const std::string& token,uint64_t& value) {
            if(token.empty())return false;
            for(char c:token)if(c<'0'||c>'9')return false;
            try {size_t used=0;value=std::stoull(token,&used);return used==token.size();}catch(...){return false;}
        };
        uint64_t row_inode=0,row_uid=0;
        if(!decimal(fields[9],row_inode) || !decimal(fields[7],row_uid))return false;
        if(row_inode==inode) {if(row_uid!=expected)return false;++matches;}
    }
    return in.eof() && !in.bad() && matches==1;
}
struct Accepted { Fd fd; Evidence evidence; };
class Listener {
    Fd fd_; Expect expected_; Evidence evidence_;
public:
    Listener()=default;
    Listener(const Listener&)=delete;Listener& operator=(const Listener&)=delete;
    Listener(Listener&&)=default;Listener& operator=(Listener&&)=default;
    const Evidence& evidence()const{return evidence_;}
    // No accept/adopt API taking arbitrary FD. The exact retained listener performs accept4.
    Accepted accept_one(int timeout_ms=1000) {
        Accepted result;
        if(evidence_.status!=Status::ListenerEvidence || timeout_ms<0 || timeout_ms>5000)return result;
        sockaddr_in now{};uint64_t retained=0;
        if(!tcp4(fd_.get(),true,now) || !cookie(fd_.get(),retained) || retained!=evidence_.cookie)return result;
        pollfd p{fd_.get(),POLLIN,0};if(poll(&p,1,timeout_ms)!=1 || !(p.revents&POLLIN))return result;
        Fd flow(accept4(fd_.get(),nullptr,nullptr,SOCK_CLOEXEC|SOCK_NONBLOCK));
        Evidence e;
        if(!tcp4(flow.get(),false,e.local) || e.local.sin_addr.s_addr!=evidence_.local.sin_addr.s_addr ||
           e.local.sin_port!=evidence_.local.sin_port || !cookie(flow.get(),e.cookie) || e.cookie==evidence_.cookie)return result;
        e.listener_cookie=evidence_.cookie;
        socklen_t n=sizeof(e.original);
        e.original_candidate=getsockopt(flow.get(),SOL_IP,80,&e.original,&n)==0 && n==sizeof(e.original) &&
            e.original.sin_family==AF_INET && e.original.sin_port!=0 && e.original.sin_addr.s_addr!=0;
        e.status=Status::AcceptedFlowEvidence; result.fd=std::move(flow);result.evidence=e;return result;
    }
    static Listener receive(int control,const ChildLease& child,const Expect& expected,int timeout_ms=1000) {
        Listener result;
        bool nonce_present=false;for(uint8_t b:expected.nonce)nonce_present=nonce_present || b!=0;
        sockaddr_storage peer{};socklen_t peerlen=sizeof(peer);
        if(!nonce_present || !child.live() || expected.port==0 || (expected.address>>24)!=127 || timeout_ms<0 || timeout_ms>5000 ||
           !socket_int(control,SO_TYPE,SOCK_SEQPACKET) || !socket_int(control,SO_PASSCRED,1) ||
           getsockname(control,reinterpret_cast<sockaddr*>(&peer),&peerlen)!=0 || peer.ss_family!=AF_UNIX)return result;
        pollfd p{control,POLLIN|POLLHUP,0};if(poll(&p,1,timeout_ms)!=1)return result;
        Frame frame{};iovec io{&frame,sizeof(frame)};
        alignas(cmsghdr) char ancillary[CMSG_SPACE(sizeof(ucred))+CMSG_SPACE(16*sizeof(int))]{};
        msghdr m{};m.msg_iov=&io;m.msg_iovlen=1;m.msg_control=ancillary;m.msg_controllen=sizeof(ancillary);
        ssize_t count=recvmsg(control,&m,MSG_CMSG_CLOEXEC|MSG_DONTWAIT);
        std::vector<Fd> rights;bool invalid=false,authenticated=false;
        for(cmsghdr* c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)) {
            if(c->cmsg_len<CMSG_LEN(0)) {invalid=true;continue;}
            size_t bytes=c->cmsg_len-CMSG_LEN(0);
            if(c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_RIGHTS) {
                if(bytes%sizeof(int))invalid=true;
                for(size_t i=0;i<bytes/sizeof(int);++i) {int f;std::memcpy(&f,CMSG_DATA(c)+i*sizeof(int),sizeof(f));rights.emplace_back(f);}
            } else if(c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_CREDENTIALS && bytes==sizeof(ucred) && !authenticated) {
                ucred sender{};std::memcpy(&sender,CMSG_DATA(c),sizeof(sender));authenticated=true;
                if(sender.pid!=child.pid() || sender.uid!=expected.uid || sender.gid!=expected.gid)invalid=true;
            } else invalid=true;
        }
        if(count!=sizeof(Frame) || invalid || !authenticated || rights.size()!=1 ||
           (m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) || frame.magic!=0x4e435349 || frame.version!=1 || frame.kind!=1 || frame.nonce!=expected.nonce || !child.live())return result;
        Evidence e;struct stat st{};
        int fd=rights[0].get();
        if(fstat(fd,&st)!=0 || !S_ISSOCK(st.st_mode) || st.st_uid!=expected.uid ||
           !tcp4(fd,true,e.local) || ntohl(e.local.sin_addr.s_addr)!=expected.address || ntohs(e.local.sin_port)!=expected.port ||
           !cookie(fd,e.cookie) || !table_owner(st.st_ino,expected.uid))return result;
        e.inode_uid=st.st_uid;e.table_uid=expected.uid;e.inode=st.st_ino;e.status=Status::ListenerEvidence;
        int flags=fcntl(fd,F_GETFL);
        if(flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)!=0)return result;
        result.fd_=std::move(rights[0]);result.expected_=expected;result.evidence_=e;return result;
    }
};
} // namespace netcap_socket_identity
