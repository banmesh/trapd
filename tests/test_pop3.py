#!/usr/bin/env python3
"""Test the POP3 handler: banner, USER/PASS, QUIT."""
from trapd_common import run_test, connect, recv_until, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    banner, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("banner +OK", ok and banner.startswith(b"+OK "), banner[:60])

    s.sendall(b"USER bob\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("USER -> +OK", ok and resp.startswith(b"+OK"), resp[:40])

    s.sendall(b"PASS secret\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("PASS -> -ERR", ok and resp.startswith(b"-ERR "), resp[:60])

    s.sendall(b"QUIT\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("QUIT -> +OK Bye", ok and resp.startswith(b"+OK "), resp[:40])

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("pop3", "Test the trapd POP3 handler", test)