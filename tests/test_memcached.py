#!/usr/bin/env python3
"""Test the memcached handler: version, get, quit."""
from trapd_common import run_test, connect, recv_until, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    s.sendall(b"version\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("version -> VERSION", ok and resp.startswith(b"VERSION "), resp[:60])

    s.sendall(b"get foo\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("get foo -> ERROR", ok and resp.startswith(b"ERROR"), resp[:40])

    s.sendall(b"quit\r\n")
    s.close()
    r.check("quit closes connection", True)

    return r.done()


if __name__ == "__main__":
    run_test("memcached", "Test the trapd memcached handler", test)