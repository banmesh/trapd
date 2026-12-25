#!/usr/bin/env python3
"""Test the trapd LDAP handler: send a BindRequest, expect InvalidCredentials."""
import socket
import struct
from trapd_common import run_test, connect, recv_exact, Result


def ber_len(n):
    """Encode a BER length (short or long form)."""
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xff])


def ber_tlv(tag, content):
    """Encode a BER TLV."""
    return bytes([tag]) + ber_len(len(content)) + content


def ldap_bind_request(msgid, dn, password):
    """Build an LDAP BindRequest (simple auth) as a BER-encoded LDAPMessage."""
    # BindRequest ::= [APPLICATION 0] SEQUENCE {
    #   version INTEGER (3),
    #   name LDAPDN (OCTET STRING),
    #   authentication AuthenticationChoice (simple [0] OCTET STRING)
    # }
    version = ber_tlv(0x02, b"\x03")  # INTEGER 3
    name = ber_tlv(0x04, dn.encode())
    simple = ber_tlv(0x80, password.encode())  # [0] OCTET STRING
    bind_req = ber_tlv(0x60, version + name + simple)  # [APPLICATION 0]
    msgid_tlv = ber_tlv(0x02, bytes([msgid]))
    return ber_tlv(0x30, msgid_tlv + bind_req)  # LDAPMessage SEQUENCE


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    req = ldap_bind_request(1, "cn=admin,dc=example,dc=com", "hunter2")
    s.sendall(req)

    # LDAPMessage response: SEQUENCE { messageID INTEGER, BindResponse [APPLICATION 1] }
    # BindResponse contains resultCode (ENUMERATED), matchedDN, diagnosticMessage.
    # We just check that we get a response and that it contains resultCode 49
    # (InvalidCredentials) somewhere in the BER.
    s.settimeout(args.timeout)
    try:
        resp = s.recv(1024)
    except socket.timeout:
        resp = b""

    r.check("response received", len(resp) > 0, resp[:32].hex() if resp else "timeout")
    # resultCode 49 = 0x31, encoded as ENUMERATED (0x0a) with length 1
    r.check("resultCode InvalidCredentials (49)",
            b"\x0a\x01\x31" in resp,
            resp.hex()[:80] if resp else "no response")

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("ldap", "Test the trapd LDAP handler", test)