#!/usr/bin/env python3
"""Test the VNC handler: version exchange, security type, challenge, response, failure."""
import struct
from trapd_common import run_test, connect, recv_exact, recv_until, Result


def test(host, port, args):
    r = Result()
    s = connect(host, port, args.timeout)

    # Server banner: "RFB 003.008\n"
    banner = recv_exact(s, 12, args.timeout)
    r.check("banner RFB 003.008",
            banner == b"RFB 003.008\n", banner.decode("latin-1") if banner else "timeout")

    # Client version
    s.sendall(b"RFB 003.008\n")

    # Server security types: count + list. trapd offers 1 type: 2 (VNC auth).
    sec = recv_exact(s, 2, args.timeout)
    r.check("one security type", sec is not None and sec[0] == 1, sec.hex() if sec else "timeout")
    r.check("type 2 (VNC auth)", sec is not None and sec[1] == 2, sec.hex() if sec else "timeout")

    # Client selects type 2
    s.sendall(b"\x02")

    # Server sends 16-byte challenge
    challenge = recv_exact(s, 16, args.timeout)
    r.check("16-byte challenge", challenge is not None and len(challenge) == 16,
            challenge.hex() if challenge else "timeout")

    # Client sends a 16-byte response. Any bytes work — trapd logs them as a hex hash.
    # Use a recognisable pattern so it's easy to find in the log.
    resp = bytes(range(16))
    s.sendall(resp)

    # SecurityResult: 4-byte status (1 = failed) + 4-byte reason length + reason
    hdr = recv_exact(s, 8, args.timeout)
    r.check("result header", hdr is not None, "" if hdr else "timeout")
    if hdr is not None:
        status = struct.unpack(">I", hdr[0:4])[0]
        rlen = struct.unpack(">I", hdr[4:8])[0]
        r.check("status = 1 (failed)", status == 1, str(status))
        reason = recv_exact(s, rlen, args.timeout)
        r.check("reason Authentication failure",
                reason == b"Authentication failure",
                reason.decode("latin-1") if reason else "timeout")

    s.close()
    return r.done()


if __name__ == "__main__":
    run_test("vnc", "Test the trapd VNC handler", test)