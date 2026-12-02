#!/usr/bin/env python3
"""Run on any host: python native/check_route_runtime.py
Source-contract checks, NOT execution of C++ mocks or device routing validation.
Executable C++ mock test is route_runtime_mock.cpp (requires Linux C++ compiler).
"""
import pathlib
import re
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SOURCE = (HERE / 'route_runtime.h').read_text(encoding='utf-8')
CORE = (HERE / 'core.cpp').read_text(encoding='utf-8')
MOCK = (HERE / 'route_runtime_mock.cpp').read_text(encoding='utf-8')

class RuntimeSourceChecks(unittest.TestCase):
    def test_fixed_executor(self):
        self.assertIn('"/system/bin/iptables", "-w", "1", "-t", "nat"', SOURCE)
        self.assertIn('execve(argv[0], argv.data(), env)', SOURCE)
        self.assertNotRegex(SOURCE, r'\b(system|popen|execlp|execvp)\s*\(')
        self.assertIn('std::chrono::seconds(3)', SOURCE)
        self.assertIn('Result::Indeterminate', SOURCE)
        self.assertIn('O_NOFOLLOW', SOURCE)
        self.assertIn('LOCK_EX | LOCK_NB', SOURCE)
        self.assertNotIn('"-F"', SOURCE)
        self.assertNotIn('"--flush"', SOURCE)

    def test_order_and_scope(self):
        install = SOURCE[SOURCE.index('bool install()'):SOURCE.index('bool cleanup()')]
        self.assertLess(install.index('Op::Create'), install.index('Op::Exclude'))
        self.assertLess(install.index('Op::Exclude'), install.index('Op::Redirect'))
        self.assertLess(install.index('Op::Redirect'), install.index('Op::Attach'))
        cleanup = SOURCE[SOURCE.index('bool cleanup()'):SOURCE.index('// Read-only candidate')]
        self.assertLess(cleanup.index('Op::Detach'), cleanup.index('Op::DeleteRedirect'))
        self.assertLess(cleanup.index('Op::DeleteRedirect'), cleanup.index('Op::DeleteChain'))
        self.assertIn('if (!owned_) return !uncertain;', cleanup)
        self.assertIn('"--uid-owner"', SOURCE)
        self.assertIn('"--dport"', SOURCE)
        self.assertIn('"netcap:" + s.session', SOURCE)

    def test_gate_remains_closed(self):
        main = CORE[CORE.index('int main('):]
        self.assertIn('return netcap_route_runtime::blocked_session();', main)
        self.assertNotIn('PosixExecutor', main)
        self.assertIn('missing_independent_death_watchdog', SOURCE)
        self.assertIn('missing_original_destination_roundtrip', SOURCE)
        self.assertNotRegex(re.sub(r'//[^\n]*', '', MOCK), r'PosixExecutor\s+\w+')
        self.assertIn('assert(!remaining.cleanup() && remaining.uncertain)', MOCK)

if __name__ == '__main__':
    unittest.main(verbosity=2)
