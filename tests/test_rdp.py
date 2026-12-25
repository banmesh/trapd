#!/usr/bin/env python3
"""Test the RDP handler: TPKT/X.224 connection request with mstshash cookie."""
from trapd_common import run_test, connect, recv_exact, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    user = b"testuser"
    cookie = b"Cookie: mstshash=" + user + b"\r\n"
    x224 = b"\x0e\xe0\x00\x00\x00\x00\x00" + cookie
    tpkt = b"\x03\x00" + (4 + len(x224)).to_bytes(2, "big") + x224
    s.sendall(tpkt)

    reply = recv_exact(s, 19, args.timeout)
    expected = bytes.fromhex("030000130ed000001234000300080005000000")
    r.check("19-byte reply", reply is not None and len(reply) == 19,
            reply.hex() if reply else "timeout")
    r.check("reply matches X.224 negotiation failure",
            reply == expected, reply.hex() if reply else "timeout")

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("rdp", "Test the trapd RDP handler", test)