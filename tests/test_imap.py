#!/usr/bin/env python3
"""Test the IMAP handler: banner, LOGIN, LOGOUT."""
from trapd_common import run_test, connect, recv_until, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    banner, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("banner * OK", ok and banner.startswith(b"* OK "), banner[:60])

    s.sendall(b"a1 LOGIN carol pw\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("LOGIN -> a1 NO", ok and resp.startswith(b"a1 NO "), resp[:80])

    s.sendall(b"a2 LOGOUT\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("LOGOUT -> BYE", ok and b"BYE" in resp, resp[:80])

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("imap", "Test the trapd IMAP handler", test)