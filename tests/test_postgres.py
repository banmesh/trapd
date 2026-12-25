#!/usr/bin/env python3
"""Test the Postgres handler: startup message, cleartext auth request, password, error."""
import struct
from trapd_common import run_test, connect, recv_exact, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    # StartupMessage: length (big-endian u32) + protocol 196608 (3.0) + k/v pairs
    startup = b"user\x00alice\x00database\x00testdb\x00\x00"
    pkt = struct.pack(">II", 4 + 4 + len(startup), 196608) + startup
    s.sendall(pkt)

    # AuthenticationCleartextPassword: 'R' + length 8 + code 3
    hdr = recv_exact(s, 9, args.timeout)
    ok = hdr is not None and hdr[0:1] == b"R"
    r.check("auth request R", ok, hdr.hex() if hdr else "timeout")
    if ok:
        length = struct.unpack(">I", hdr[1:5])[0]
        code = struct.unpack(">I", hdr[5:9])[0]
        r.check("auth length 8", length == 8, str(length))
        r.check("auth code 3 (cleartext)", code == 3, str(code))

    # PasswordMessage: 'p' + length + password + NUL
    pw = b"mypass\x00"
    s.sendall(b"p" + struct.pack(">I", 4 + len(pw)) + pw)

    # ErrorResponse: 'E' + length + fields
    hdr = recv_exact(s, 5, args.timeout)
    ok = hdr is not None and hdr[0:1] == b"E"
    r.check("error response E", ok, hdr.hex() if hdr else "timeout")
    if ok:
        length = struct.unpack(">I", hdr[1:5])[0]
        body = recv_exact(s, length - 4, args.timeout)
        r.check("error mentions auth failed",
                body is not None and b"password authentication failed" in body,
                body[:80] if body else "timeout")

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("postgres", "Test the trapd Postgres handler", test)