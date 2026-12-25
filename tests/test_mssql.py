#!/usr/bin/env python3
"""Test the MSSQL handler: TDS PRELOGIN, then a cleartext LOGIN7."""
import struct

from trapd_common import run_test, connect, recv_exact, Result

USER, PASSWORD, DATABASE = "sa", "testpass", "master"


def packet(ptype, body):
    return struct.pack(">BBHHBB", ptype, 1, 8 + len(body), 0, 1, 0) + body


def read_packet(s, timeout):
    hdr = recv_exact(s, 8, timeout)
    if hdr is None:
        return None, b""
    body = recv_exact(s, int.from_bytes(hdr[2:4], "big") - 8, timeout)
    return hdr[0], body or b""


def obfuscate(password):
    raw = password.encode("utf-16-le")
    return bytes((((b << 4) | (b >> 4)) & 0xFF) ^ 0xA5 for b in raw)


def login7():
    # HostName, UserName, Password, AppName, ServerName, unused,
    # CltIntName, Language, Database
    values = ["testhost", USER, PASSWORD, "test_mssql", "trapd", "", "", "", DATABASE]
    table, data = b"", b""
    for i, v in enumerate(values):
        raw = obfuscate(v) if i == 2 else v.encode("utf-16-le")
        table += struct.pack("<HH", 94 + len(data), len(raw) // 2)
        data += raw
    fixed = struct.pack("<IIIIIIII", 94 + len(data), 0x74000004, 4096, 7, 1, 0, 0, 0)
    fixed += struct.pack("<I", 0x0409)  # LCID
    # ClientID, SSPI, AtchDBFile, ChangePassword, cbSSPILong
    tail = bytes(6) + bytes(4) * 3 + bytes(4)
    return fixed[:36] + table + tail + data


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    # VERSION and ENCRYPTION options; the client says "encryption off".
    prelogin = struct.pack(">BHHBHHB", 0, 11, 6, 1, 17, 1, 0xFF) + bytes(6) + b"\x00"
    s.sendall(packet(0x12, prelogin))
    ptype, body = read_packet(s, args.timeout)
    r.check("prelogin reply", ptype == 0x04, body.hex())
    enc = None
    i = 0
    while i + 5 <= len(body) and body[i] != 0xFF:
        token, off, _ = struct.unpack(">BHH", body[i:i + 5])
        if token == 1 and off < len(body):
            enc = body[off]
        i += 5
    r.check("encryption not supported", enc == 2, f"value={enc}")

    s.sendall(packet(0x10, login7()))
    ptype, body = read_packet(s, args.timeout)
    ok = ptype == 0x04 and len(body) >= 7 and body[0] == 0xAA
    number = int.from_bytes(body[3:7], "little") if ok else None
    r.check("error 18456", number == 18456, f"number={number}")
    print(f"  expect in log: user={USER} password={PASSWORD} database={DATABASE}")

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("mssql", "Test the trapd MSSQL handler", test)
