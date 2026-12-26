#!/usr/bin/env python3
"""Run all trapd protocol tests against one host."""
import importlib
import os
import sys
from trapd_common import resolve_host, resolve_port, DEFAULT_PORTS

TESTS = [
    ("ftp", "test_ftp"),
    ("pop3", "test_pop3"),
    ("imap", "test_imap"),
    ("redis", "test_redis"),
    ("memcached", "test_memcached"),
    ("postgres", "test_postgres"),
    ("mysql", "test_mysql"),
    ("vnc", "test_vnc"),
    ("rdp", "test_rdp"),
    ("raw", "test-raw"),
    ("ldap", "test_ldap"),
    ("smb", "test_smb"),
    ("snmp", "test_snmp"),
    ("rsync", "test_rsync"),
    ("mssql", "test_mssql"),
    ("socks", "test_socks"),
]


class Args:
    def __init__(self, timeout):
        self.timeout = timeout


def main():
    import argparse
    p = argparse.ArgumentParser(description="Run all trapd protocol tests")
    p.add_argument("host", nargs="?", default=None)
    p.add_argument("-H", "--host", dest="host_opt", default=None)
    p.add_argument("-t", "--timeout", type=float, default=3.0)
    p.add_argument("-s", "--service", action="append", default=None,
                   help="run only these services (repeatable)")
    a = p.parse_args()

    host = resolve_host(a.host_opt or a.host)
    args = Args(a.timeout)
    services = a.service or [s for s, _ in TESTS]

    print(f"trapd protocol tests against {host}")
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
