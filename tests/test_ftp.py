#!/usr/bin/env python3
"""Test the FTP handler: banner, USER/PASS login, QUIT."""
import sys
from trapd_common import run_test, connect, recv_until, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    banner, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("banner 220", ok and banner.startswith(b"220 "), banner[:40])

    s.sendall(b"USER alice\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("USER -> 331", ok and resp.startswith(b"331 "), resp[:60])

    s.sendall(b"PASS hunter2\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("PASS -> 530", ok and resp.startswith(b"530 "), resp[:60])

    s.sendall(b"QUIT\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("QUIT -> 221", ok and resp.startswith(b"221 "), resp[:40])

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("ftp", "Test the trapd FTP handler", test)