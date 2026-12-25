#!/usr/bin/env python3
"""Test the Redis handler: inline AUTH, RESP-array AUTH, PING before auth."""
from trapd_common import run_test, connect, recv_until, Result


def test(host, port, args):
    r = Result()

    # Inline command form
    s = connect(host, port, args.timeout)
    s.sendall(b"AUTH default mypass\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("inline AUTH -> -WRONGPASS", ok and resp.startswith(b"-WRONGPASS"), resp[:80])

    s.sendall(b"PING\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("inline PING -> -NOAUTH", ok and resp.startswith(b"-NOAUTH"), resp[:80])

    s.sendall(b"QUIT\r\n")
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("inline QUIT -> +OK", ok and resp.startswith(b"+OK"), resp[:40])
    s.close()

    # RESP array form (what redis-cli sends)
    s = connect(host, port, args.timeout)
    cmd = b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n"
    s.sendall(cmd)
    resp, ok = recv_until(s, b"\r\n", args.timeout)
    r.check("RESP AUTH -> -WRONGPASS", ok and resp.startswith(b"-WRONGPASS"), resp[:80])
    s.close()

    return r.done()


if __name__ == "__main__":
    run_test("redis", "Test the trapd Redis handler", test)