#!/usr/bin/env python3
"""Test an SSH honeypot (Cowrie): banner, auth, optional shell.

Shells out to the system `ssh` client because implementing SSH key exchange
in stdlib Python is not practical. Requires `ssh` on PATH (OpenSSH).
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from trapd_common import run_test, Result


def test(host, port, args):
    r = Result()
    user, password = "testuser", "testpass"

    askpass = os.path.join(os.path.dirname(__file__), "_askpass.sh")
    with open(askpass, "w") as f:
        f.write("#!/bin/sh\necho %s\n" % password)
    os.chmod(askpass, 0o700)

    env = os.environ.copy()
    env["SSH_ASKPASS"] = askpass
    env["SSH_ASKPASS_REQUIRE"] = "force"
    env["DISPLAY"] = ":0"

    cmd = [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=%d" % int(args.timeout),
        "-o", "PreferredAuthentications=password",
        "-o", "PubkeyAuthentication=no",
        "-p", str(port),
              "%s@%s" % (user, host),
        "exit",
              ]

    try:
        proc = subprocess.run(
            cmd, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=args.timeout + 5,
        )
    except subprocess.TimeoutExpired:
        r.check("ssh connection", False, "timeout")
        return r.done()
    finally:
        try:
            os.remove(askpass)
        except OSError:
            pass

    stderr = proc.stderr.decode("latin-1", errors="replace")
    stdout = proc.stdout.decode("latin-1", errors="replace")

    r.check("connection not refused",
            "Connection refused" not in stderr,
            stderr[:120])
    r.check("SSH server responded",
            "Permission denied" in stderr or "Welcome" in stdout or proc.returncode == 0,
            (stderr + stdout)[:120])

    return r.done()


if __name__ == "__main__":
    run_test("ssh", "Test an SSH honeypot (Cowrie)", test)