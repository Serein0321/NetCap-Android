#pragma once
// P0 fail-closed prototype. No subprocess, netfilter mutation, listener or daemon.
// Included by core.cpp because the existing build compiles that translation unit only.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>

namespace netcap_route {
constexpr int kBlocked = 78;
struct Scope {
    uint32_t target_uid = 0, proxy_uid = 0, target_port = 0, listener_port = 0;
    std::string session;
    std::string destination; // Optional fixed public IPv4 for the dedicated controller.
    Scope() = default;
    Scope(uint32_t target, uint32_t proxy, uint32_t port, uint32_t listener, std::string id,
          std::string fixed_destination = {})
        : target_uid(target), proxy_uid(proxy), target_port(port), listener_port(listener),
          session(std::move(id)), destination(std::move(fixed_destination)) {}
};
inline bool decimal(const char* text, uint32_t minimum, uint32_t maximum, uint32_t& value) {
    if (!text || !*text || std::strlen(text) > 10) return false;
    uint64_t n = 0;
    for (const char* p = text; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        n = n * 10 + unsigned(*p - '0');
        if (n > maximum) return false;
    }
    if (n < minimum) return false;
    value = static_cast<uint32_t>(n);
    return true;
}
inline bool scope(int argc, char** argv, Scope& s) {
    // One explicit UID and one TCP port, primary Android user only. No shell strings.
    if (argc != 7 || !decimal(argv[2], 10000, 19999, s.target_uid) ||
        !decimal(argv[3], 10000, 19999, s.proxy_uid) || s.target_uid == s.proxy_uid ||
        !decimal(argv[4], 1, 65535, s.target_port) ||
        !decimal(argv[5], 1024, 65535, s.listener_port) || s.target_port == s.listener_port)
        return false;
    s.session = argv[6];
    if (s.session.size() != 16) return false;
    for (char c : s.session)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}
inline int blocked(const char* operation, const char* reason) {
    // Both strings are fixed literals controlled by this helper, never user input.
    std::printf("{\"event\":\"route-result\",\"schemaVersion\":1,\"operation\":\"%s\","
                "\"supported\":false,\"applied\":false,\"reason\":\"%s\"}\n", operation, reason);
    return kBlocked;
}
inline int probe() {
    // Observation is not an execution test. Never su, exec iptables, or disable SELinux.
    std::string enforcing;
    std::ifstream selinux("/sys/fs/selinux/enforce");
    std::getline(selinux, enforcing);
    const char* se = enforcing == "1" ? "enforcing" : enforcing == "0" ? "permissive" : "unknown";
    bool executable = access("/system/bin/iptables", X_OK) == 0 ||
                      access("/system/bin/iptables-legacy", X_OK) == 0;
    std::printf("{\"event\":\"route-capabilities\",\"schemaVersion\":1,\"supported\":false,"
                "\"mode\":\"probe-only\",\"checks\":{\"root\":\"%s\",\"selinux\":\"%s\","
                "\"iptablesExecutable\":\"%s\",\"ipv4Nat\":\"unverified\","
                "\"ipv6Nat\":\"unverified\",\"ownerMatch\":\"unverified\","
                "\"redirect\":\"unverified\",\"originalDestination\":\"unverified\","
                "\"sessionAttribution\":\"unverified\",\"watchdogCleanup\":\"unverified\"},"
                "\"reason\":\"device_route_and_original_destination_not_verified;live_routing_disabled\"}\n",
                getuid() == 0 && geteuid() == 0 ? "observed" : "absent", se,
                executable ? "present" : "absent");
    return 0; // Report delivered successfully; this is NOT readiness or permission to install.
}
inline int dry_run(int argc, char** argv) {
    Scope s;
    if (!scope(argc, argv, s)) return blocked("dry-run", "invalid_scope");
    const std::string chain = "NC_" + s.session; // 19 bytes, never a system chain.
    // Declarative specification ONLY, not executable commands or evidence of success.
    std::printf("{\"event\":\"route-plan\",\"schemaVersion\":1,\"supported\":false,"
                "\"dryRun\":true,\"applied\":false,\"family\":\"ipv4\",\"protocol\":\"tcp\","
                "\"targetUid\":%u,\"proxyUid\":%u,\"targetPort\":%u,\"listenerPort\":%u,"
                "\"listenerAddress\":\"127.0.0.1\",\"chain\":\"%s\",\"session\":\"%s\","
                "\"hook\":\"nat/OUTPUT\",\"excludeDestinations\":[\"0.0.0.0/8\",\"10.0.0.0/8\","
                "\"100.64.0.0/10\",\"127.0.0.0/8\",\"169.254.0.0/16\",\"172.16.0.0/12\","
                "\"192.0.0.0/24\",\"192.0.2.0/24\",\"192.168.0.0/16\",\"198.18.0.0/15\","
                "\"198.51.100.0/24\",\"203.0.113.0/24\",\"224.0.0.0/4\",\"240.0.0.0/4\"],"
                "\"requiredGates\":[\"selinux_enforcing\",\"kernel_owner_redirect_test\","
                "\"original_destination_roundtrip\",\"per_flow_session_attribution\","
                "\"proxy_listener_and_recorder_ready\",\"no_unknown_vpn\",\"exclusive_session_lock\","
                "\"controlled_fd_eof_and_heartbeat_watchdog\"],"
                "\"transaction\":{\"install\":[\"verify_chain_ownership_or_fail\","
                "\"create_owned_chain_if_absent\",\"populate_exact_scope_if_absent\","
                "\"attach_exact_jump_last_if_absent\"],"
                "\"rollback\":[\"delete_exact_owned_jump_first\",\"delete_exact_owned_rules\","
                "\"delete_empty_owned_chain\"],\"repeatInstall\":\"verify_identical_or_fail\","
                "\"repeatRemove\":\"already_absent_is_noop\","
                "\"controllerDeath\":\"detach_exact_owned_jump_first\","
                "\"forbidden\":[\"flush_system_chain\",\"flush_conntrack\",\"disable_selinux\"]},"
                "\"reason\":\"specification_only;no_rule_executor_or_watchdog_implemented\"}\n",
                s.target_uid, s.proxy_uid, s.target_port, s.listener_port, chain.c_str(), s.session.c_str());
    return 0;
}
// Called before the legacy Root gate, but only these fixed subcommands are accepted.
inline int dispatch(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "route-probe") == 0) return probe();
    if (argc >= 2 && std::strcmp(argv[1], "route-dry-run") == 0) return dry_run(argc, argv);
    if (argc >= 2 && std::strncmp(argv[1], "route-", 6) == 0)
        return blocked("rejected", "live_routing_disabled;only_route-probe_and_route-dry-run_supported");
    return -1;
}
} // namespace netcap_route
