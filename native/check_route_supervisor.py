#!/usr/bin/env python3
"""Host-only source/contract checks; no Android device, root or routing required.
Run: python native/check_route_supervisor.py
Optional Android compile-only: NDK clang++ --target=aarch64-linux-android33
  -std=c++17 -Wall -Wextra -fsyntax-only native/core.cpp
No device routing, original-destination recovery or watchdog is validated here.
"""
import json
import pathlib
import re
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SOURCE = (HERE / 'route_supervisor.h').read_text(encoding='utf-8')
CORE = (HERE / 'core.cpp').read_text(encoding='utf-8')


def printf_contracts():
    # Decode adjacent C string literals, then replace fixed printf placeholders.
    for match in re.finditer(r'std::printf\(\s*((?:"(?:\\.|[^"\\])*"\s*)+)', SOURCE):
        text = ''.join(json.loads(s) for s in re.findall(r'"(?:\\.|[^"\\])*"', match[1]))
        text = text.replace('%s', 'sample').replace('%u', '12345')
        yield json.loads(text)


class RouteStaticChecks(unittest.TestCase):
    def test_no_rule_executor_or_socket_operations(self):
        code = re.sub(r'//[^\n]*', '', SOURCE)
        self.assertNotRegex(code, r'\b(system|popen|exec\w*|fork|socket|bind|listen|connect|setsockopt|getsockopt|kill|unlink|remove|rename|chmod|chown)\s*\(')
        self.assertNotRegex(code, r'\b(open|fopen)\s*\(')
        self.assertNotIn('std::ofstream', code)

    def test_contract_is_json_and_fail_closed(self):
        messages = list(printf_contracts())
        self.assertEqual(len(messages), 3)
        for message in messages:
            self.assertEqual(message['schemaVersion'], 1)
            self.assertIs(message['supported'], False)
        probe = next(m for m in messages if m['event'] == 'route-capabilities')
        self.assertEqual(probe['checks']['originalDestination'], 'unverified')
        self.assertEqual(probe['checks']['watchdogCleanup'], 'unverified')
        plan = next(m for m in messages if m['event'] == 'route-plan')
        self.assertIs(plan['applied'], False)
        self.assertTrue(plan['dryRun'])
        self.assertEqual(plan['listenerAddress'], '127.0.0.1')
        self.assertIn('original_destination_roundtrip', plan['requiredGates'])
        self.assertIn('per_flow_session_attribution', plan['requiredGates'])
        self.assertEqual(plan['transaction']['rollback'][0], 'delete_exact_owned_jump_first')

    def test_scope_constraints_and_early_dispatch(self):
        self.assertIn('10000, 19999, s.target_uid', SOURCE)
        self.assertIn('10000, 19999, s.proxy_uid', SOURCE)
        self.assertIn('s.target_uid == s.proxy_uid', SOURCE)
        self.assertIn('1, 65535, s.target_port', SOURCE)
        self.assertIn('1024, 65535, s.listener_port', SOURCE)
        self.assertIn('s.target_port == s.listener_port', SOURCE)
        self.assertIn('s.session.size() != 16', SOURCE)
        self.assertIn('argc != 7', SOURCE)
        self.assertIn('return kBlocked;', SOURCE)
        main = CORE[CORE.index('int main('):]
        self.assertLess(main.index('netcap_route::dispatch'), main.index('if (getuid() != 0)'))
        self.assertIn('only_route-probe_and_route-dry-run_supported', SOURCE)


if __name__ == '__main__':
    unittest.main(verbosity=2)
