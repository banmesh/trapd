#!/usr/bin/env python3
"""Test an SMTP honeypot (Mailoney): EHLO, AUTH PLAIN credential capture."""
import base64
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from trapd_common import run_test, connect, recv_until, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    banner, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("banner 220", ok and banner.startswith(b"220 "), banner[:80])

    s.sendall(b"EHLO test.example.com\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("EHLO -> 250", ok and resp.startswith(b"250"), resp[:120])

    user, password = "testuser", "testpass"
    payload = base64.b64encode(
        b"\x00" + user.encode() + b"\x00" + password.encode()
    ).decode()
    s.sendall(("AUTH PLAIN %s\r\n" % payload).encode())

    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("AUTH response (235 or 535)",
            ok and (resp.startswith(b"235") or resp.startswith(b"535")),
            resp[:120])

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("smtp", "Test an SMTP honeypot (Mailoney)", test)