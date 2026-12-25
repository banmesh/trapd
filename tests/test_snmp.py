#!/usr/bin/env python3
"""Test the trapd SNMP handler: send an SNMPv1 GetRequest, expect it to be logged.

SNMP is UDP, so this test uses SOCK_DGRAM. The trap doesn't necessarily reply
to a GetRequest (the gosnmp TrapListener only handles Trap/Inform PDUs), so
the wire-level check is just "the packet was sent without error". The log
check is done separately with `tail | jq`.
"""
import socket
from trapd_common import run_test, Result


def ber_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xff])


def ber_tlv(tag, content):
    return bytes([tag]) + ber_len(len(content)) + content


def ber_int(n):
    if n == 0:
        return ber_tlv(0x02, b"\x00")
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return ber_tlv(0x02, b)


def ber_oid(oid):
    parts = [int(x) for x in oid.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        if p < 0x80:
            out += bytes([p])
        else:
            # base-128 continuation
            chunks = []
            while p:
                chunks.append(p & 0x7f)
                p >>= 7
            chunks.reverse()
            for i, c in enumerate(chunks):
                out += bytes([c | (0x80 if i < len(chunks) - 1 else 0)])
    return ber_tlv(0x06, out)


def snmp_get_request(community, oid):
    """Build an SNMPv1 GetRequest PDU."""
    version = ber_int(0)  # SNMPv1
    comm = ber_tlv(0x04, community.encode())
    # GetRequest-PDU ::= [0] SEQUENCE { request-id, error-status, error-index, variable-bindings }
    req_id = ber_int(1)
    err_status = ber_int(0)
    err_index = ber_int(0)
    # VarBindList: SEQUENCE OF VarBind { name OID, value NULL }
    varbind = ber_tlv(0x30, ber_oid(oid) + ber_tlv(0x05, b""))
    varbind_list = ber_tlv(0x30, varbind)
    pdu = ber_tlv(0xa0, req_id + err_status + err_index + varbind_list)
    return ber_tlv(0x30, version + comm + pdu)


def test(host, port, args):
    r = Result()
    # SNMP is UDP — connect() on SOCK_DGRAM doesn't establish a connection,
    # it just sets the default peer for send/recv.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(args.timeout)
    try:
        s.connect((host, port))
    except OSError as e:
        r.check("udp connect", False, str(e))
        s.close()
        return r.done()

    pkt = snmp_get_request("public", "1.3.6.1.2.1.1.1.0")
    try:
        s.send(pkt)
        r.check("packet sent", True, f"{len(pkt)} bytes")
    except OSError as e:
        r.check("packet sent", False, str(e))
        s.close()
        return r.done()

    # The TrapListener may or may not reply to a GetRequest. If it does,
    # we get a response; if not, recv times out. Either is acceptable —
    # the trap's job is to log the packet, not to answer it.
    try:
        resp = s.recv(1024)
        r.check("response received (optional)", True, f"{len(resp)} bytes")
    except socket.timeout:
        r.check("response received (optional)", True, "no reply (expected for GetRequest)")

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("snmp", "Test the trapd SNMP handler", test)