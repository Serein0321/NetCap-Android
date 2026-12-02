// Linux host: c++ -std=c++17 -Wall -Wextra native/route_runtime_mock.cpp -o /tmp/netcap-route-mock
// Then run /tmp/netcap-route-mock. No PosixExecutor is instantiated; no routing occurs.
#include "route_runtime.h"
#include <cassert>
#include <iostream>
using namespace netcap_route_runtime;
struct MockExecutor {
    std::vector<Op> calls;
    int fail_at = -1;
    Result failure = Result::Failed;
    Result run(Op op, const Scope&, size_t = 0) {
        calls.push_back(op);
        return static_cast<int>(calls.size()) == fail_at ? failure : Result::Success;
    }
};
int main() {
    ControlParser parser;
    assert(parser.byte('P') == ControlParser::Message::Partial);
    assert(parser.byte('I') == ControlParser::Message::Partial);
    assert(parser.byte('N') == ControlParser::Message::Partial);
    assert(parser.byte('G') == ControlParser::Message::Partial);
    assert(parser.byte('\n') == ControlParser::Message::Heartbeat);
    for (char c : std::string("STOP")) assert(parser.byte(c) == ControlParser::Message::Partial);
    assert(parser.byte('\n') == ControlParser::Message::Stop);
    assert(parser.byte(';') == ControlParser::Message::Invalid);
    Scope s;
    s.target_uid = 10001; s.proxy_uid = 10002; s.target_port = 443;
    s.listener_port = 18080; s.session = "0123456789abcdef";
    assert(valid(s));
    Scope bad = s; bad.target_uid = s.proxy_uid; assert(!valid(bad));
    bad = s; bad.session = "a;reboot"; assert(command(Op::Attach, bad).empty());
    bad = s; bad.listener_port = 80; assert(!valid(bad));
    for (Op op : {Op::Create, Op::Exclude, Op::Redirect, Op::Attach, Op::Detach,
                  Op::DeleteRedirect, Op::DeleteExclude, Op::DeleteChain}) {
        auto a = command(op, s);
        assert(a[0] == "/system/bin/iptables");
        for (const auto& token : a) assert(token != "-F" && token != "--flush" && token != "sh");
    }
    MockExecutor executor;
    Transaction<MockExecutor> transaction(executor, s);
    assert(transaction.install());
    assert(executor.calls.front() == Op::Create && executor.calls.back() == Op::Attach);
    size_t installed = executor.calls.size();
    assert(transaction.install() && executor.calls.size() == installed);
    assert(transaction.cleanup());
    assert(executor.calls[installed] == Op::Detach && executor.calls.back() == Op::DeleteChain);
    size_t removed = executor.calls.size();
    assert(transaction.cleanup() && executor.calls.size() == removed);
    // Every failed installation step rolls back only after successful exclusive chain creation.
    for (int fail = 1; fail <= static_cast<int>(installed); ++fail) {
        MockExecutor e; e.fail_at = fail;
        Transaction<MockExecutor> t(e, s);
        assert(!t.install() && !t.active);
        if (fail == 1) assert(e.calls.size() == 1); // Existing/conflicting chain untouched.
        else assert(e.calls.back() == Op::DeleteChain);
    }
    MockExecutor ambiguous; ambiguous.fail_at = 1; ambiguous.failure = Result::Indeterminate;
    Transaction<MockExecutor> unknown(ambiguous, s);
    assert(!unknown.install() && unknown.uncertain && !unknown.cleanup());
    MockExecutor detach_failure;
    Transaction<MockExecutor> remaining(detach_failure, s);
    assert(remaining.install());
    detach_failure.fail_at = static_cast<int>(detach_failure.calls.size()) + 1;
    assert(!remaining.cleanup() && remaining.uncertain);
    assert(detach_failure.calls.back() == Op::Detach); // Never erase live chain on failed detach.
    assert(remaining.cleanup()); // Retry only the exact owned resources.
    std::cout << "route runtime mock checks passed; no live executor invoked\n";
}
