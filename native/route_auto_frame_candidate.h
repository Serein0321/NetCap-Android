#pragma once
// Unwired protocol candidate for future single-UID public-IPv4 TCP/443 automatic TLS.
// The production controller must continue to reject version 2 until the complete
// route, bypass, lifecycle, Android kernel and crash-recovery gate has passed.
#include "route_runtime.h"
#include <cstring>

namespace netcap_route_auto_candidate {
using namespace netcap_route_runtime;
constexpr size_t kCandidateFrameSize = 52;
inline uint32_t candidate_be32(const unsigned char* p) { return uint32_t(p[0])<<24|uint32_t(p[1])<<16|uint32_t(p[2])<<8|p[3]; }
inline bool decode(const unsigned char* b, size_t n, const std::string& nonce, Scope& output) {
    if (!b || n != kCandidateFrameSize || std::memcmp(b, "NCRC", 4) || candidate_be32(b + 4) != 2 ||
        nonce.size() != 32 || std::memcmp(b + 8, nonce.data(), 32) ||
        candidate_be32(b + 44) != 443 || candidate_be32(b + 48) != 0) return false;
    Scope candidate = output;
    candidate.target_uid = candidate_be32(b + 40); candidate.target_port = 443;
    candidate.destination.clear();
    if (!valid(candidate)) return false;
    output = std::move(candidate); return true;
}
}
