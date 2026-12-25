#!/usr/bin/env python3
"""Test the raw handler on every raw port configured in the trapd-extra service."""
import sys
from trapd_common import run_test, connect, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)
    payload = b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"
    s.sendall(payload)
    s.settimeout(args.timeout)
    try:
        data = s.recv(256)
    except Exception:
        data = b""
    r.check("no response", data == b"", data[:40])
    s.close()
    return r.done()


if __name__ == "__main__":
    # Parse a host, then test 8080, 9200, 27017
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("-t", "--timeout", type=float, default=3.0)
    a = p.parse_args()
    ok = True
    for port in (8080, 9200, 27017):
        print(f"--- raw:{port} ---")
        ok = test(a.host, port, a) and ok
    sys.exit(0 if ok else 1)