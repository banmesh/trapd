#!/usr/bin/env python3
"""Run only the Cowrie/Mailoney tests (ssh, telnet, smtp).

Kept separate from tests/test_all.py because trapd doesn't implement these
protocols — running them against a trapd host would always fail.
"""
import argparse
import importlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from trapd_common import resolve_host, resolve_port

TESTS = [
    ("ssh",    "test_ssh"),
    ("telnet", "test_telnet"),
    ("smtp",   "test_smtp"),
    ("raw",    "test_raw"),
]


class Args:
    def __init__(self, timeout):
        self.timeout = timeout


def main():
    p = argparse.ArgumentParser(description="Run Cowrie/Mailoney protocol tests")
    p.add_argument("host", nargs="?", default=None)
    p.add_argument("-H", "--host", dest="host_opt", default=None)
    p.add_argument("-t", "--timeout", type=float, default=3.0)
    p.add_argument("-s", "--service", action="append", default=None)
    a = p.parse_args()

    host = resolve_host(a.host_opt or a.host)
    args = Args(a.timeout)
    services = a.service or [s for s, _ in TESTS]

    print(f"extra honeypot tests against {host}")
    print()

    passed = failed = 0
    for svc, modname in TESTS:
        if svc not in services:
            continue
        port = resolve_port(svc)
        print(f"=== {svc} ({host}:{port}) ===")
        try:
            mod = importlib.import_module(modname)
            ok = mod.test(host, port, args)
        except Exception as e:
            print(f"  [FAIL] exception: {e!r}")
            ok = False
        if ok:
            passed += 1
        else:
            failed += 1
        print()

    print(f"summary: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()