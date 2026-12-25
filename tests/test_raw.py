#!/usr/bin/env python3
"""Test the raw handler: send bytes on an arbitrary port, expect no response,
verify the log captured them. The log check is done by the caller (tail | jq);
this script only verifies the connection is accepted and then closed."""
import socket
import sys
from trapd_common import run_test, connect, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    # Send a recognisable payload. The handler reads up to 256 bytes and
    # closes without responding, so the read should return empty.
    payload = b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"
    s.sendall(payload)

    s.settimeout(args.timeout)
    try:
        data = s.recv(256)
    except socket.timeout:
        data = b""
    r.check("connection closed after send", data == b"", data[:40])

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("raw", "Test the trapd raw handler", test)