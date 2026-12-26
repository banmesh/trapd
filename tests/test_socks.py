#!/usr/bin/env python3
"""Test the trapd SOCKS handler: SOCKS4, SOCKS4a, SOCKS5 (no-auth and user/pass).

The handler parses the CONNECT request, logs a "socks" event with the target
host and port, and refuses the connection (REP=0x02 for SOCKS5, CD=0x5B for
SOCKS4). No outbound connection is ever made.
"""
import socket
import struct
from trapd_common import run_test, connect, recv_exact, Result


def socks5_noauth(host, port, args):
    """SOCKS5 with no-auth: greeting, method selection, CONNECT request."""
    r = Result()
    s = connect(host, port, args.timeout)

    # Greeting: VER=5, NMETHODS=1, METHODS=[0x00]
    s.sendall(b"\x05\x01\x00")
    resp = recv_exact(s, 2, args.timeout)
    r.check("SOCKS5 method reply", resp == b"\x05\x00", resp.hex() if resp else "timeout")

    # CONNECT request: VER=5, CMD=1, RSV=0, ATYP=3 (domain), LEN, "example.com", PORT=80
    domain = b"example.com"
    req = b"\x05\x01\x00\x03" + bytes([len(domain)]) + domain + struct.pack(">H", 80)
    s.sendall(req)

    # Reply: VER=5, REP=0x02 (not allowed), RSV=0, ATYP=1, BND.ADDR=0.0.0.0, BND.PORT=0
    resp = recv_exact(s, 10, args.timeout)
    r.check("SOCKS5 reply received", resp is not None and len(resp) == 10,
            resp.hex() if resp else "timeout")
    if resp:
        r.check("SOCKS5 REP=0x02 (not allowed)", resp[1] == 0x02, hex(resp[1]))
        r.check("SOCKS5 version=5", resp[0] == 0x05, hex(resp[0]))

    s.close()
    return r.done()


def socks5_userpass(host, port, args):
    """SOCKS5 with user/pass auth: greeting, auth sub-negotiation, then CONNECT."""
    r = Result()
    s = connect(host, port, args.timeout)

    # Greeting: VER=5, NMETHODS=1, METHODS=[0x02] (user/pass)
    s.sendall(b"\x05\x01\x02")
    resp = recv_exact(s, 2, args.timeout)
    r.check("SOCKS5 method reply (user/pass)", resp == b"\x05\x02", resp.hex() if resp else "timeout")

    # Auth: VER=0x01, ULEN, UNAME, PLEN, PASSWD
    user, passwd = b"testuser", b"testpass"
    s.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(passwd)]) + passwd)
    resp = recv_exact(s, 2, args.timeout)
    r.check("SOCKS5 auth reply (failure)", resp == b"\x01\x01", resp.hex() if resp else "timeout")

    # After failed auth, the connection is closed by the handler (it returns nil).
    # No CONNECT request is sent. Verify the connection is closed.
    s.settimeout(args.timeout)
    try:
        data = s.recv(1)
    except socket.timeout:
        data = b""
    r.check("connection closed after failed auth", data == b"", data[:1].hex() if data else "closed")

    s.close()
    return r.done()


def socks4(host, port, args):
    """SOCKS4 with a userid."""
    r = Result()
    s = connect(host, port, args.timeout)

    # Request: VN=4, CD=1 (CONNECT), DSTPORT=80, DSTIP=1.2.3.4, USERID="user1\0"
    req = b"\x04\x01" + struct.pack(">H", 80) + socket.inet_aton("1.2.3.4") + b"user1\x00"
    s.sendall(req)

    # Reply: VN=0, CD=0x5B (request rejected or failed), DSTPORT=0, DSTIP=0.0.0.0
    resp = recv_exact(s, 8, args.timeout)
    r.check("SOCKS4 reply received", resp is not None and len(resp) == 8,
            resp.hex() if resp else "timeout")
    if resp:
        r.check("SOCKS4 CD=0x5B (rejected)", resp[1] == 0x5b, hex(resp[1]))
        r.check("SOCKS4 VN=0", resp[0] == 0x00, hex(resp[0]))

    s.close()
    return r.done()


def socks4a(host, port, args):
    """SOCKS4a with a hostname (DSTIP=0.0.0.x)."""
    r = Result()
    s = connect(host, port, args.timeout)

    # Request: VN=4, CD=1, DSTPORT=80, DSTIP=0.0.0.1, USERID="user1\0", HOSTNAME="example.com\0"
    req = (b"\x04\x01" + struct.pack(">H", 80) + socket.inet_aton("0.0.0.1")
           + b"user1\x00" + b"example.com\x00")
    s.sendall(req)

    resp = recv_exact(s, 8, args.timeout)
    r.check("SOCKS4a reply received", resp is not None and len(resp) == 8,
            resp.hex() if resp else "timeout")
    if resp:
        r.check("SOCKS4a CD=0x5B (rejected)", resp[1] == 0x5b, hex(resp[1]))

    s.close()
    return r.done()


def test(host, port, args):
    """Run all SOCKS variants and combine the results."""
    all_ok = True
    for name, fn in [
        ("socks5 no-auth", socks5_noauth),
        ("socks5 user/pass", socks5_userpass),
        ("socks4", socks4),
        ("socks4a", socks4a),
    ]:
        print(f"  --- {name} ---")
        ok = fn(host, port, args)
        if not ok:
            all_ok = False
    return all_ok


if __name__ == "__main__":
    run_test("socks", "Test the trapd SOCKS handler", test)