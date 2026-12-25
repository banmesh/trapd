#!/usr/bin/env python3
"""Test LDAPS using a BindRequest and expect InvalidCredentials."""
import ssl

from test_ldap import ldap_bind_request
from trapd_common import Result, connect, run_test


def test(host, port, args):
    result = Result()
    raw = connect(host, port, args.timeout)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    sock = context.wrap_socket(raw, server_hostname=host)
    sock.settimeout(args.timeout)
    sock.sendall(ldap_bind_request(1, "cn=admin,dc=example,dc=com", "test-pass"))

    try:
        response = sock.recv(1024)
    except TimeoutError:
        response = b""

    result.check("TLS connection established", sock.version() is not None,
                 sock.version() or "no TLS version")
    result.check("LDAP response received", bool(response), response[:32].hex())
    result.check("resultCode InvalidCredentials (49)",
                 b"\x0a\x01\x31" in response,
                 response.hex()[:80] if response else "no response")
    sock.close()
    return result.done()


if __name__ == "__main__":
    run_test("ldaps", "Test the trapd LDAPS handler", test)