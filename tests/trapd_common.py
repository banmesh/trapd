#!/usr/bin/env python3
"""Shared helpers for the trapd protocol tests.

Host resolution order:
  1. --host / -H argument
  2. TRAPD_HOST environment variable
  3. first positional argument
  4. 127.0.0.1 (fallback)

Port resolution order:
  1. --port / -p argument
  2. TRAPD_<SERVICE>_PORT environment variable (e.g. TRAPD_FTP_PORT)
  3. the service's default container port
"""

import argparse
import os
import socket
import sys
import time

# Default container-side ports. The host side may be different — override with
# --port or TRAPD_<SERVICE>_PORT.
DEFAULT_PORTS = {
    "ftp": 2121,
    "pop3": 1110,
    "imap": 1143,
    "redis": 6379,
    "postgres": 5432,
    "mysql": 3306,
    "vnc": 5900,
    "rdp": 3389,
    "memcached": 11211,
    "raw": 8080,
    "ldap": 389,
    "ldaps": 636,
    "snmp": 161,
    "smb": 445,
    "socks": 1080,
    # extra honeypots (Cowrie, Mailoney) — not trapd
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,

}


def resolve_host(cli_host=None):
    if cli_host:
        return cli_host
    env = os.environ.get("TRAPD_HOST")
    if env:
        return env
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        return sys.argv[1]
    return "127.0.0.1"


def resolve_port(service, cli_port=None):
    if cli_port is not None:
        return int(cli_port)
    env_key = "TRAPD_%s_PORT" % service.upper()
    env = os.environ.get(env_key)
    if env:
        return int(env)
    return DEFAULT_PORTS[service]


def make_argparser(service, description):
    p = argparse.ArgumentParser(description=description)
    p.add_argument("host", nargs="?", default=None,
                   help="trapd host (default: TRAPD_HOST env or 127.0.0.1)")
    p.add_argument("-H", "--host", dest="host_opt", default=None,
                   help="trapd host (overrides positional)")
    p.add_argument("-p", "--port", type=int, default=None,
                   help="trapd port for %s (default: TRAPD_%s_PORT or %d)"
                        % (service, service.upper(), DEFAULT_PORTS[service]))
    p.add_argument("-t", "--timeout", type=float, default=3.0,
                   help="socket timeout in seconds (default: 3)")
    return p


def connect(host, port, timeout=3.0):
    """Open a TCP connection; returns the socket or raises."""
    return socket.create_connection((host, port), timeout=timeout)


def recv_until(sock, marker, timeout=3.0):
    """Read until the marker appears or the timeout expires.

    Returns (data, ok). ok is True iff the marker was found.
    """
    sock.settimeout(timeout)
    data = b""
    try:
        while marker not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    return data, marker in data


def recv_exact(sock, n, timeout=3.0):
    """Read exactly n bytes. Returns the bytes or None on short read/timeout."""
    sock.settimeout(timeout)
    data = b""
    try:
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                return None
            data += chunk
    except socket.timeout:
        return None
    return data


class Result:
    def __init__(self):
        self.steps = []
        self.ok = True

    def check(self, name, condition, detail=""):
        status = "ok" if condition else "FAIL"
        if not condition:
            self.ok = False
        self.steps.append((name, condition, detail))
        print(f"  [{status:4s}] {name}" + (f"  {detail}" if detail else ""))
        return condition

    def done(self):
        return self.ok


def run_test(service, description, body):
    """Common entry point: parse args, resolve host/port, call body(host, port, args).

    body is responsible for the actual protocol exchange and must return a
    bool (True = pass). Any exception is caught and reported as a failure.
    """
    parser = make_argparser(service, description)
    args = parser.parse_args()
    host = resolve_host(args.host_opt or args.host)
    port = resolve_port(service, args.port)
    print(f"testing {service} at {host}:{port}")
    try:
        ok = body(host, port, args)
    except Exception as e:
        print(f"  [FAIL] exception: {e!r}")
        ok = False
    sys.exit(0 if ok else 1)


def fix_sys_path_for_extra():
    """Call from scripts under tests/extra/ so they can import trapd_common."""
    import os, sys
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
