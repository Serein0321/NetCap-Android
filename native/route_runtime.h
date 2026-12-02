#pragma once
// Independent P0 building blocks. No live entry is enabled: readiness evidence is missing.
// Never call these on a host as an integration test. Tests use MockExecutor exclusively.
#include "route_supervisor.h"
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <vector>

namespace netcap_route_runtime {
using netcap_route::Scope;
enum class Op { Create, Exclude, Redirect, Attach, Detach, DeleteRedirect, DeleteExclude, DeleteChain };
inline const std::vector<std::string>& exclusions() {
    static const std::vector<std::string> values = {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"};
    return values;
}
inline bool valid(const Scope& s) {
    if (s.target_uid < 10000 || s.target_uid > 19999 || s.proxy_uid < 10000 || s.proxy_uid > 19999 ||
        s.target_uid == s.proxy_uid || s.target_port < 1 || s.target_port > 65535 ||
        s.listener_port < 1024 || s.listener_port > 65535 || s.target_port == s.listener_port || s.session.size() != 16)
        return false;
    for (char c : s.session) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    if (!s.destination.empty()) {
        in_addr address{}; char canonical[INET_ADDRSTRLEN]{};
        if (inet_pton(AF_INET, s.destination.c_str(), &address) != 1 ||
            !inet_ntop(AF_INET, &address, canonical, sizeof(canonical)) || s.destination != canonical) return false;
        uint32_t ip = ntohl(address.s_addr);
        if ((ip >> 24) == 0 || (ip >> 24) == 10 || (ip >> 24) == 127 || ip >= 0xe0000000u ||
            (ip & 0xffc00000u) == 0x64400000u || (ip & 0xffff0000u) == 0xa9fe0000u ||
            (ip & 0xfff00000u) == 0xac100000u || (ip & 0xffff0000u) == 0xc0a80000u ||
            (ip & 0xffffff00u) == 0xc0000000u || (ip & 0xffffff00u) == 0xc0000200u ||
            (ip & 0xfffe0000u) == 0xc6120000u || (ip & 0xffffff00u) == 0xc6336400u ||
            (ip & 0xffffff00u) == 0xcb007100u) return false;
    }
    return true;
}
// No external argument vectors accepted. All tokens are constants or validated integers/hex.
inline std::vector<std::string> command(Op op, const Scope& s, size_t index = 0) {
    if (!valid(s)) return {};
    std::string chain = "NC_" + s.session;
    std::vector<std::string> a = {"/system/bin/iptables", "-w", "1", "-t", "nat"};
    auto append = [&](std::initializer_list<std::string> tokens) { a.insert(a.end(), tokens); };
    if (op == Op::Create) append({"-N", chain});
    else if (op == Op::DeleteChain) append({"-X", chain});
    else if (op == Op::Exclude || op == Op::DeleteExclude) {
        if (index >= exclusions().size()) return {};
        append({op == Op::Exclude ? "-A" : "-D", chain, "-d", exclusions()[index], "-j", "RETURN"});
    } else if (op == Op::Attach || op == Op::Detach) {
        append({op == Op::Attach ? "-A" : "-D", "OUTPUT", "-p", "tcp", "-m", "owner", "--uid-owner",
                std::to_string(s.target_uid), "--dport", std::to_string(s.target_port), "-m", "comment",
                "--comment", "netcap:" + s.session, "-j", chain});
    } else {
        append({op == Op::Redirect ? "-A" : "-D", chain, "-p", "tcp", "-m", "owner", "--uid-owner",
                std::to_string(s.target_uid), "--dport", std::to_string(s.target_port), "-j", "REDIRECT",
                "--to-ports", std::to_string(s.listener_port)});
    }
    if (!s.destination.empty() && (op == Op::Attach || op == Op::Detach || op == Op::Redirect || op == Op::DeleteRedirect)) {
        // Insert after chain token, preserving the exact legacy vector for empty scopes.
        a.insert(a.begin() + 7, {"-d", s.destination + "/32"});
    }
    return a;
}
enum class Result { Success, Failed, Indeterminate };
// Root-owned lock; reject symlinks/nonregular files and never unlink while locking.
class ExclusiveLock {
    int fd_ = -1;
public:
    ExclusiveLock() = default;
    ExclusiveLock(const ExclusiveLock&) = delete;
    ExclusiveLock& operator=(const ExclusiveLock&) = delete;
    bool acquire() {
        if (fd_ >= 0 || getuid() != 0 || geteuid() != 0) return false;
        int fd = open("/data/adb/netcap-route.lock", O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) return false;
        struct stat st{};
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 || st.st_nlink != 1 ||
            (st.st_mode & 0077) != 0 || flock(fd, LOCK_EX | LOCK_NB) != 0) { close(fd); return false; }
        fd_ = fd;
        return true;
    }
    ~ExclusiveLock() { if (fd_ >= 0) close(fd_); }
};
class PosixExecutor {
public:
    Result run(Op op, const Scope& s, size_t index = 0) {
        auto args = command(op, s, index);
        if (args.empty() || getuid() != 0 || geteuid() != 0) return Result::Failed;
        std::string enforcing;
        std::ifstream input("/sys/fs/selinux/enforce");
        std::getline(input, enforcing);
        if (enforcing != "1") return Result::Failed;
        struct stat st{};
        if (lstat(args[0].c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
            (st.st_mode & 0022) != 0 || access(args[0].c_str(), X_OK) != 0) return Result::Failed;
        std::vector<char*> argv;
        for (auto& a : args) argv.push_back(&a[0]);
        argv.push_back(nullptr);
        pid_t child = fork();
        if (child < 0) return Result::Failed;
        if (child == 0) {
            // Fixed environment, no shell, no PATH lookup, no inherited control-channel IO.
            int nullfd = open("/dev/null", O_RDWR);
            if (nullfd < 0) _exit(126);
            for (int fd = 0; fd <= 2; ++fd) if (dup2(nullfd, fd) < 0) _exit(126);
            if (nullfd > 2) close(nullfd);
            char path[] = "PATH=/system/bin";
            char* env[] = {path, nullptr};
            execve(argv[0], argv.data(), env);
            _exit(127);
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        int status = 0;
        for (;;) {
            pid_t waited = waitpid(child, &status, WNOHANG);
            if (waited == child) return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? Result::Success : Result::Failed;
            if (waited < 0 && errno != EINTR) return Result::Indeterminate;
            if (std::chrono::steady_clock::now() >= deadline) {
                kill(child, SIGKILL);
                // Bounded reap attempt; D-state child must not hang the controller forever.
                for (int attempt = 0; attempt < 100; ++attempt) {
                    if (waitpid(child, &status, WNOHANG) == child) break;
                    poll(nullptr, 0, 10);
                }
                return Result::Indeterminate; // A timed-out command MAY already have applied.
            }
            poll(nullptr, 0, 10);
        }
    }
};
// Tracks only a chain created successfully by THIS transaction; preexisting chains are not adopted.
// It cannot prove recovery after an indeterminate CREATE or SIGKILL: those are explicit blockers.
// This state machine is intentionally usable with mocks without process/root dependencies.
template<class Executor> class Transaction {
    Executor& executor_;
    Scope scope_;
    bool owned_ = false, redirect_attempted_ = false, attach_attempted_ = false;
    size_t exclusions_attempted_ = 0;
public:
    bool active = false, uncertain = false;
    Transaction(Executor& executor, Scope scope) : executor_(executor), scope_(scope) {}
    bool install() {
        if (active) return true;
        if (!valid(scope_) || uncertain || owned_) return false;
        Result created = executor_.run(Op::Create, scope_);
        if (created != Result::Success) { uncertain = created == Result::Indeterminate; return false; }
        owned_ = true;
        for (size_t i = 0; i < exclusions().size(); ++i) {
            exclusions_attempted_ = i + 1;
            if (executor_.run(Op::Exclude, scope_, i) != Result::Success) { cleanup(); return false; }
        }
        redirect_attempted_ = true;
        if (executor_.run(Op::Redirect, scope_) != Result::Success) { cleanup(); return false; }
        attach_attempted_ = true; // Track even timeout/failure: a command may have committed.
        if (executor_.run(Op::Attach, scope_) != Result::Success) { cleanup(); return false; }
        active = true;
        return true;
    }
    bool cleanup() {
        active = false;
        if (!owned_) return !uncertain;
        // Never erase a chain while its OUTPUT reference may remain.
        if (attach_attempted_) {
            if (executor_.run(Op::Detach, scope_) != Result::Success) { uncertain = true; return false; }
            attach_attempted_ = false;
        }
        if (redirect_attempted_) {
            if (executor_.run(Op::DeleteRedirect, scope_) != Result::Success) { uncertain = true; return false; }
            redirect_attempted_ = false;
        }
        while (exclusions_attempted_) {
            if (executor_.run(Op::DeleteExclude, scope_, exclusions_attempted_ - 1) != Result::Success) {
                uncertain = true; return false;
            }
            --exclusions_attempted_;
        }
        if (executor_.run(Op::DeleteChain, scope_) != Result::Success) { uncertain = true; return false; }
        owned_ = false;
        uncertain = false;
        return true;
    }
};
// Fixed bounded control protocol, separate from legacy capture's newline-stop protocol.
// Watchdog integration is deliberately absent: this parser alone cannot survive SIGKILL.
class ControlParser {
    std::string pending_;
public:
    enum class Message { Partial, Heartbeat, Stop, Invalid };
    Message byte(char c) {
        if (c == '\n') {
            std::string line;
            line.swap(pending_);
            if (line == "PING") return Message::Heartbeat;
            if (line == "STOP") return Message::Stop;
            return Message::Invalid;
        }
        if (pending_.size() >= 4 || (c < 'A' || c > 'Z')) return Message::Invalid;
        pending_ += c;
        return Message::Partial;
    }
};
// Call only from a dedicated supervisor holding the lock, with a separately authenticated
// inherited pipe. This implementation handles EOF/error/deadline, but is NOT a SIGKILL guard.
// cleanup() result propagates; failures must not be reported as successful removal.
template<class TransactionType> bool monitor_control(int fd, TransactionType& transaction) {
    struct stat st{};
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISFIFO(st.st_mode)) return transaction.cleanup();
    ControlParser parser;
    auto last_heartbeat = std::chrono::steady_clock::now();
    bool stop = false;
    while (!stop) {
        if (std::chrono::steady_clock::now() - last_heartbeat >= std::chrono::seconds(5)) break;
        pollfd control{fd, POLLIN | POLLHUP, 0};
        int result = poll(&control, 1, 100);
        if (result < 0) { if (errno == EINTR) continue; break; }
        if (control.revents & (POLLERR | POLLNVAL)) break;
        if (control.revents & (POLLIN | POLLHUP)) {
            char buffer[128];
            ssize_t n = read(fd, buffer, sizeof(buffer));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            for (ssize_t i = 0; i < n; ++i) {
                auto message = parser.byte(buffer[i]);
                if (message == ControlParser::Message::Heartbeat) last_heartbeat = std::chrono::steady_clock::now();
                if (message == ControlParser::Message::Stop || message == ControlParser::Message::Invalid) {
                    stop = true; break;
                }
            }
        }
    }
    return transaction.cleanup();
}
// Read-only candidate extraction, NOT proof of REDIRECT/session ownership. Output is never
// usable unless a caller provides independent per-flow attribution and a verified roundtrip.
// No live caller supplies those proofs in this prototype.
inline bool original_destination_candidate(int accepted_fd, const Scope& s, sockaddr_in& output) {
    if (!valid(s)) return false;
    int type = 0;
    socklen_t type_length = sizeof(type);
    sockaddr_in local{}, original{};
    socklen_t local_length = sizeof(local), original_length = sizeof(original);
    if (getsockopt(accepted_fd, SOL_SOCKET, SO_TYPE, &type, &type_length) != 0 || type != SOCK_STREAM ||
        getsockname(accepted_fd, reinterpret_cast<sockaddr*>(&local), &local_length) != 0 ||
        local_length != sizeof(local) || local.sin_family != AF_INET ||
        ntohl(local.sin_addr.s_addr) != 0x7f000001u || ntohs(local.sin_port) != s.listener_port)
        return false;
    // Linux SO_ORIGINAL_DST = 80; option availability alone is never a capability pass.
    if (getsockopt(accepted_fd, SOL_IP, 80, &original, &original_length) != 0 ||
        original_length != sizeof(original) || original.sin_family != AF_INET ||
        ntohs(original.sin_port) != s.target_port) return false;
    uint32_t address = ntohl(original.sin_addr.s_addr);
    if ((address >> 24) == 0 || (address >> 24) == 10 || (address >> 24) == 127 ||
        (address & 0xffc00000u) == 0x64400000u || (address & 0xffff0000u) == 0xa9fe0000u ||
        (address & 0xfff00000u) == 0xac100000u || (address & 0xffffff00u) == 0xc0000000u ||
        (address & 0xffffff00u) == 0xc0000200u || (address & 0xffff0000u) == 0xc0a80000u ||
        (address & 0xfffe0000u) == 0xc6120000u || (address & 0xffffff00u) == 0xc6336400u ||
        (address & 0xffffff00u) == 0xcb007100u || address >= 0xe0000000u) return false;
    output = original;
    return true;
}
inline int blocked_session() {
    return netcap_route::blocked("session", "live_routing_disabled;missing_listener_uid_attestation;missing_original_destination_roundtrip;missing_flow_attribution;missing_independent_death_watchdog;indeterminate_command_recovery_unverified");
}
} // namespace netcap_route_runtime
