#!/usr/bin/env python3
import socket, sys

HOST = "127.0.0.1"
CASES = [
    ("ftp",       2121, b"USER alice\r\nPASS hunter2\r\nQUIT\r\n", b"220 "),
    ("pop3",      1110, b"USER bob\r\nPASS secret\r\nQUIT\r\n",   b"+OK "),
    ("imap",      1143, b"a1 LOGIN carol pw\r\na2 LOGOUT\r\n",    b"* OK "),
    ("redis",     6379, b"AUTH default mypass\r\nPING\r\nQUIT\r\n", b"-WRONGPASS"),
    ("memcached", 11211, b"version\r\nquit\r\n",                  b"VERSION "),
]

def one(port, payload, expect):
    s = socket.create_connection((HOST, port), timeout=2)
    s.sendall(payload)
    s.settimeout(1)
    data = b""
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return expect in data, data

failed = 0
for name, port, payload, expect in CASES:
    try:
        ok, data = one(port, payload, expect)
    except Exception as e:
        print(f"{name:10s} FAIL  {e}")
        failed += 1
        continue
    if ok:
        print(f"{name:10s} ok")
    else:
        print(f"{name:10s} FAIL  got {data!r}")
        failed += 1

sys.exit(1 if failed else 0)