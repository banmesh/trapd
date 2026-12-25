#!/usr/bin/env python3
"""Test a Telnet honeypot (Cowrie): login prompt, password prompt, shell."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from trapd_common import run_test, connect, recv_until, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    data, ok = recv_until(s, b"login", args.timeout)
    r.check("login prompt", ok, data[:120])

    s.sendall(b"testuser\r\n")
    time.sleep(0.2)

    data, ok = recv_until(s, b"assword", args.timeout)
    r.check("password prompt", ok, data[:120])

    s.sendall(b"testpass\r\n")
    time.sleep(0.2)

    data, ok = recv_until(s, b"#", args.timeout)
    r.check("shell prompt after login", ok, data[:120])

    s.sendall(b"whoami\r\n")
    data, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("command response", len(data) > 0, data[:80])

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("telnet", "Test a Telnet honeypot (Cowrie)", test)