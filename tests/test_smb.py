#!/usr/bin/env python3
"""Test the trapd SMB handler: SMB2 NEGOTIATE + SESSION_SETUP (NTLMSSP Type 1)."""
import socket
import struct
from trapd_common import run_test, connect, recv_exact, Result


def netbios_frame(msg):
    """Prepend a 4-byte big-endian NetBIOS length prefix."""
    return struct.pack(">I", len(msg)) + msg


def smb2_header(cmd, msgid, session=0):
    """Build a 64-byte SMB2 header."""
    h = bytearray(64)
    h[0:4] = b"\xfeSMB"
    struct.pack_into("<H", h, 4, 64)       # StructureSize
    struct.pack_into("<H", h, 6, 0)        # CreditCharge
    struct.pack_into("<I", h, 8, 0)        # Status
    struct.pack_into("<H", h, 12, cmd)     # Command
    struct.pack_into("<H", h, 14, 1)       # CreditRequest
    struct.pack_into("<I", h, 16, 1)       # Flags (SERVER_TO_REDIR)
    struct.pack_into("<Q", h, 24, msgid)   # MessageId
    struct.pack_into("<Q", h, 40, session) # SessionId
    return bytes(h)


def smb2_negotiate(dialects=(0x0202, 0x0210)):
    """Build an SMB2 NEGOTIATE request."""
    # Negotiate Request body: StructureSize (2), DialectCount (2),
    # SecurityMode (2), Reserved (2), Capabilities (4), ClientGuid (16),
    # ClientStartTime (8 for 3.1.1), NegotiateContextOffset/Count (4 for 3.1.1),
    # then Dialects (2 bytes each)
    body = bytearray()
    body += struct.pack("<H", 36)          # StructureSize
    body += struct.pack("<H", len(dialects))  # DialectCount
    body += struct.pack("<H", 1)           # SecurityMode: signing enabled
    body += struct.pack("<H", 0)           # Reserved
    body += struct.pack("<I", 0)           # Capabilities
    body += b"\x00" * 16                   # ClientGuid
    # For SMB 2.1 (not 3.x), no NegotiateContext fields
    for d in dialects:
        body += struct.pack("<H", d)
    return smb2_header(0, 0) + bytes(body)


def smb2_session_setup_ntlm_type1():
    """Build a SESSION_SETUP request with an NTLMSSP Type 1 message."""
    # NTLMSSP Type 1 (NEGOTIATE): "NTLMSSP\0" + MessageType 1 + Flags + ...
    ntlm = b"NTLMSSP\x00" + struct.pack("<I", 1)
    ntlm += struct.pack("<I", 0x00088205)  # flags: Unicode | NTLM | AlwaysSign
    ntlm += b"\x00" * 16                   # DomainNameFields, WorkstationFields (empty)
    ntlm += struct.pack("<I", 0x0000000a)  # Version (optional)
    ntlm += b"\x00" * 8                    # padding

    # SESSION_SETUP Request body: StructureSize (2), Flags (1), SecurityMode (1),
    # Capabilities (4), Channel (4), SecurityBufferOffset (2), SecurityBufferLength (2),
    # PreviousSessionId (8), then the security buffer.
    body = bytearray()
    body += struct.pack("<H", 25)          # StructureSize
    body += bytes([0])                      # Flags
    body += bytes([1])                      # SecurityMode
    body += struct.pack("<I", 0)            # Capabilities
    body += struct.pack("<I", 0)            # Channel
    body += struct.pack("<H", 64 + 24)      # SecurityBufferOffset
    body += struct.pack("<H", len(ntlm))    # SecurityBufferLength
    body += struct.pack("<Q", 0)            # PreviousSessionId
    body += ntlm

    return smb2_header(1, 1) + bytes(body)


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    # 1. SMB2 NEGOTIATE
    s.sendall(netbios_frame(smb2_negotiate()))
    hdr = recv_exact(s, 4, args.timeout)
    if hdr is None:
        r.check("negotiate response", False, "timeout")
        s.close()
        return r.done()
    length = struct.unpack(">I", hdr)[0]
    body = recv_exact(s, length, args.timeout)
    if body is None:
        r.check("negotiate response body", False, "timeout")
        s.close()
        return r.done()
    r.check("negotiate response", body[:4] == b"\xfeSMB", body[:4].hex())
    r.check("negotiate status 0", struct.unpack("<I", body[8:12])[0] == 0,
            str(struct.unpack("<I", body[8:12])[0]))
    r.check("negotiate cmd 0", struct.unpack("<H", body[12:14])[0] == 0,
            str(struct.unpack("<H", body[12:14])[0]))
    # Dialect should be 2.1 (0x0210) or 2.0.2 (0x0202)
    dialect = struct.unpack("<H", body[68:70])[0]
    r.check("dialect 2.1 or 2.0.2", dialect in (0x0210, 0x0202), hex(dialect))

    # 2. SESSION_SETUP with NTLMSSP Type 1
    s.sendall(netbios_frame(smb2_session_setup_ntlm_type1()))
    hdr = recv_exact(s, 4, args.timeout)
    if hdr is None:
        r.check("session setup response", False, "timeout")
        s.close()
        return r.done()
    length = struct.unpack(">I", hdr)[0]
    body = recv_exact(s, length, args.timeout)
    if body is None:
        r.check("session setup response body", False, "timeout")
        s.close()
        return r.done()
    r.check("session setup response", body[:4] == b"\xfeSMB", body[:4].hex())
    status = struct.unpack("<I", body[8:12])[0]
    r.check("status MoreProcessing (0xC0000016)", status == 0xC0000016, hex(status))
    # The response should contain an NTLMSSP Type 2 challenge
    r.check("NTLMSSP Type 2 in response", b"NTLMSSP\x00" in body,
            "yes" if b"NTLMSSP\x00" in body else "no")

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("smb", "Test the trapd SMB handler", test)