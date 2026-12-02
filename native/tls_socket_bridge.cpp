// Query/peek only; never accepts, routes, changes credentials, consumes TLS, or claims UID ownership.
#include <jni.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <dirent.h>
#include <cstdlib>
#include <vector>
#include <algorithm>

// The app-owned live Java listener pins its exclusive loopback tuple. Public
// Android has no PFD.fromSocket(ServerSocket); enumerate only this process's FDs,
// duplicate candidates before inspection, and require one unique kernel cookie.
// No hidden Java fields, external /proc PID, or caller-supplied FD are used.
extern "C" JNIEXPORT jint JNICALL
Java_io_github_netcap_app_RootTlsController_duplicateListenerPort(JNIEnv*, jclass, jint port) {
    if (port < 1024 || port > 65535) return -1;
    DIR* directory = opendir("/proc/self/fd");
    if (!directory) return -1;
    unsigned rows = 0; int retained = -1; uint64_t retainedCookie = 0; bool invalid = false;
    while (dirent* entry = readdir(directory)) {
        if (++rows > 8192) { invalid = true; break; }
        const char* text = entry->d_name;
        if (!*text || *text < '0' || *text > '9') continue;
        char* end = nullptr; long raw = strtol(text, &end, 10);
        if (!end || *end || raw < 0 || raw > 1048576) { invalid = true; break; }
        int copy = fcntl(static_cast<int>(raw), F_DUPFD_CLOEXEC, 3);
        if (copy < 0) continue;
        struct stat st{}; sockaddr_storage local{}; socklen_t n = sizeof(local);
        int listening = 0, protocol = 0, type = 0; socklen_t option = sizeof(int);
        bool candidate = fstat(copy, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == getuid() &&
            getsockopt(copy, SOL_SOCKET, SO_TYPE, &type, &option) == 0 && type == SOCK_STREAM &&
            getsockopt(copy, SOL_SOCKET, SO_ACCEPTCONN, &listening, &option) == 0 && listening == 1 &&
            getsockopt(copy, SOL_SOCKET, SO_PROTOCOL, &protocol, &option) == 0 && protocol == IPPROTO_TCP &&
            getsockname(copy, reinterpret_cast<sockaddr*>(&local), &n) == 0;
        bool tuple = false;
        if (local.ss_family == AF_INET && n == sizeof(sockaddr_in)) {
            auto* v4 = reinterpret_cast<sockaddr_in*>(&local);
            tuple = ntohl(v4->sin_addr.s_addr) == 0x7f000001u && ntohs(v4->sin_port) == port;
        } else if (local.ss_family == AF_INET6 && n == sizeof(sockaddr_in6)) {
            auto* v6 = reinterpret_cast<sockaddr_in6*>(&local);
            const unsigned char expected[16] = {0,0,0,0,0,0,0,0,0,0,255,255,127,0,0,1};
            tuple = std::memcmp(v6->sin6_addr.s6_addr, expected, 16) == 0 && ntohs(v6->sin6_port) == port && v6->sin6_scope_id == 0;
        }
        candidate = candidate && tuple;
        if (!candidate) { close(copy); continue; }
        uint64_t cookie = 0; n = sizeof(cookie);
        if (getsockopt(copy, SOL_SOCKET, SO_COOKIE, &cookie, &n) || n != sizeof(cookie) || !cookie) {
            close(copy); invalid = true; break;
        }
        if (retained >= 0) {
            close(copy);
            if (cookie != retainedCookie) { invalid = true; break; }
        } else { retained = copy; retainedCookie = cookie; }
    }
    closedir(directory);
    if (invalid && retained >= 0) { close(retained); retained = -1; }
    return retained;
}

namespace {
bool normalize4(const sockaddr_storage& storage,socklen_t length,sockaddr_in& output) {
    if(storage.ss_family==AF_INET&&length==sizeof(sockaddr_in)){output=*reinterpret_cast<const sockaddr_in*>(&storage);return true;}
    if(storage.ss_family!=AF_INET6||length!=sizeof(sockaddr_in6))return false;
    const auto* v6=reinterpret_cast<const sockaddr_in6*>(&storage);
    if(!IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr)||v6->sin6_scope_id)return false;
    output.sin_family=AF_INET;output.sin_port=v6->sin6_port;std::memcpy(&output.sin_addr.s_addr,v6->sin6_addr.s6_addr+12,4);return true;
}
void fail(JNIEnv* env, const char* message) {
    jclass type = env->FindClass("java/io/IOException");
    if (type) env->ThrowNew(type, message);
}
bool int_option(int fd, int option, int expected) {
    int value = -1; socklen_t length = sizeof(value);
    return getsockopt(fd, SOL_SOCKET, option, &value, &length) == 0 &&
        length == sizeof(value) && value == expected;
}
}
extern "C" JNIEXPORT jbyteArray JNICALL
Java_io_github_netcap_app_TransparentTlsNative_peekClientHello(JNIEnv* env, jclass, jint fd) {
    if (fd < 0 || !int_option(fd, SO_TYPE, SOCK_STREAM) || !int_option(fd, SO_ACCEPTCONN, 0) ||
        !int_option(fd, SO_PROTOCOL, IPPROTO_TCP)) {
        fail(env, "connected TCP socket required for peek"); return nullptr;
    }
    std::vector<unsigned char> bytes(65536);
    ssize_t count = recv(fd, bytes.data(), bytes.size(), MSG_PEEK | MSG_DONTWAIT);
    if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) count = 0;
    else if (count <= 0) { fail(env, "peek connection closed or failed"); return nullptr; }
    jbyteArray result = env->NewByteArray(static_cast<jsize>(count));
    if (result && count) env->SetByteArrayRegion(result, 0, static_cast<jsize>(count),
        reinterpret_cast<const jbyte*>(bytes.data()));
    std::fill(bytes.begin(), bytes.end(), 0);
    return result;
}
extern "C" JNIEXPORT jbyteArray JNICALL
Java_io_github_netcap_app_TransparentTlsNative_originalDestination(JNIEnv* env, jclass, jint fd) {
    sockaddr_in local{}, peer{}, original{};
    sockaddr_storage local_storage{}, peer_storage{};
    socklen_t local_length = sizeof(local_storage), peer_length = sizeof(peer_storage), length = sizeof(original);
    // Borrowed dup from ParcelFileDescriptor.fromSocket: never close or retain this fd.
    if (fd < 0 || !int_option(fd, SO_TYPE, SOCK_STREAM) || !int_option(fd, SO_ACCEPTCONN, 0) ||
        !int_option(fd, SO_PROTOCOL, IPPROTO_TCP) ||
        getsockname(fd, reinterpret_cast<sockaddr*>(&local_storage), &local_length) != 0 ||
        !normalize4(local_storage, local_length, local) ||
        getpeername(fd, reinterpret_cast<sockaddr*>(&peer_storage), &peer_length) != 0 ||
        !normalize4(peer_storage, peer_length, peer)) {
        fail(env, "connected IPv4 TCP socket required"); return nullptr;
    }
    // Linux netfilter SO_ORIGINAL_DST = 80. No root required to query an owned socket.
    if (getsockopt(fd, SOL_IP, 80, &original, &length) != 0 ||
        length != sizeof(original) || original.sin_family != AF_INET) {
        fail(env, "SO_ORIGINAL_DST unavailable"); return nullptr;
    }
    const uint32_t address = ntohl(original.sin_addr.s_addr);
    if (!original.sin_port || address == 0 || (address >> 24) == 127 ||
        (address >> 24) == 0 || (address >> 28) >= 14 ||
        (original.sin_addr.s_addr == local.sin_addr.s_addr && original.sin_port == local.sin_port)) {
        fail(env, "original destination is not an eligible redirected endpoint"); return nullptr;
    }
    jbyte value[6];
    std::memcpy(value, &original.sin_addr.s_addr, 4);
    std::memcpy(value + 4, &original.sin_port, 2);
    jbyteArray result = env->NewByteArray(6);
    if (result) env->SetByteArrayRegion(result, 0, 6, value);
    return result;
}
