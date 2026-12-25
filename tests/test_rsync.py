#!/usr/bin/env python3
"""Test the rsync handler: module list, then an authenticated module request."""
import base64
import hashlib

from trapd_common import run_test, connect, recv_until, Result

USER, PASSWORD, MODULE = "testuser", "testpass", "backup"


def greet(host, port, args):
    s = connect(host, port, args.timeout)
    data, ok = recv_until(s, b"\n", args.timeout)
    s.sendall(b"@RSYNCD: 31.0\n")
    return s, data, ok


def test(host, port, args):
    r = Result()

    s, data, ok = greet(host, port, args)
    r.check("greeting", ok and data.startswith(b"@RSYNCD: "), repr(data))
    s.sendall(b"#list\n")
    data, ok = recv_until(s, b"@RSYNCD: EXIT\n", args.timeout)
    r.check("module list", ok and data.startswith(MODULE.encode()), repr(data))
    s.close()

    s, _, _ = greet(host, port, args)
    s.sendall(MODULE.encode() + b"\n")
    data, ok = recv_until(s, b"\n", args.timeout)
    prefix = b"@RSYNCD: AUTHREQD "
    if r.check("auth challenge", ok and data.startswith(prefix), repr(data)):
        challenge = data[len(prefix):].strip()
        digest = hashlib.md5(PASSWORD.encode() + challenge).digest()
        response = base64.b64encode(digest).rstrip(b"=")
        s.sendall(USER.encode() + b" " + response + b"\n")
        data, ok = recv_until(s, b"\n", args.timeout)
        r.check("auth rejected", data.startswith(b"@ERROR: auth failed"), repr(data))
        print(f"  expect in log: user={USER} hash={digest.hex()}")
    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("rsync", "Test the trapd rsync handler", test)
