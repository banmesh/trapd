#!/usr/bin/env python3
"""Test the MySQL handler.

The handler sends a greeting first, then reads the client's login packet.
We parse enough of the greeting to know it's a MySQL 5.7-style greeting, then
send a minimal login packet with a known username and a bogus hashed password.
"""
import struct
from trapd_common import run_test, connect, recv_exact, Result


def read_packet(s, timeout):
    """Read one MySQL packet: 3-byte length + 1-byte seq, then the body."""
    hdr = recv_exact(s, 4, timeout)
    if hdr is None:
        return None, None
    length = int.from_bytes(hdr[:3], "little")
    seq = hdr[3]
    body = recv_exact(s, length, timeout) if length > 0 else b""
    return body, seq


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    body, seq = read_packet(s, args.timeout)
    r.check("greeting received", body is not None, "" if body else "timeout")
    if body is None:
        s.close()
        return False

    # Greeting: protocol 0x0a, server version NUL-terminated, ...
    r.check("protocol 0x0a", body[0:1] == b"\x0a", body[:1].hex())
    nul = body.find(b"\x00", 1)
    version = body[1:nul] if nul > 0 else b""
    r.check("server version present", len(version) > 0, version.decode("latin-1")[:40])

    # Build a minimal HandshakeResponse41 packet.
    # Fixed portion: capabilities (4), max packet (4), charset (1), 23 zero bytes,
    # then NUL-terminated username, then length-prefixed auth response.
    user = b"root"
    # 20-byte auth response, arbitrary — trapd logs it as hex "hash"
    auth = bytes(range(20))
    caps = struct.pack("<I", 0x00088200)  # CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH
    maxpkt = struct.pack("<I", 16 * 1024 * 1024)
    charset = b"\x21"
    reserved = b"\x00" * 23
    pkt = caps + maxpkt + charset + reserved + user + b"\x00" + bytes([len(auth)]) + auth

    hdr = len(pkt).to_bytes(3, "little") + b"\x01"
    s.sendall(hdr + pkt)

    # Server replies with an ERR packet: 0xff + error code (2, little-endian) +
    # '#' + SQL state (5) + message.
    body, seq = read_packet(s, args.timeout)
    r.check("error packet received", body is not None, "" if body else "timeout")
    if body is not None:
        r.check("first byte 0xff", body[0:1] == b"\xff", body[:1].hex())
        if len(body) >= 3:
            code = int.from_bytes(body[1:3], "little")
            r.check("error code 1045", code == 1045, str(code))
        r.check("message mentions Access denied",
                b"Access denied" in body, body[-80:] if len(body) > 80 else body)

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("mysql", "Test the trapd MySQL handler", test)