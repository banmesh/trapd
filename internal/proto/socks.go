package proto

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"trapd/internal/conn"
)

// SOCKS trap: accept SOCKS4/4a/5 connections on port 1080, parse the CONNECT
// request to extract the target host and port, log a "socks" event, and
// refuse the connection. No outbound connection is ever made.
//
// Reference: RFC 1928 (SOCKS5), RFC 1929 (SOCKS5 username/password auth),
// and the SOCKS4/4a protocol as documented by the original SOCKS spec.

const (
	socks5Version = 0x05
	socks4Version = 0x04

	socks5NoAuth       = 0x00
	socks5NoAuthMethod = 0x00
	socks5UserPass     = 0x02
	socks5NoAcceptable = 0xff

	socks5CmdConnect = 0x01
	socks5CmdBind    = 0x02
	socks5CmdUDP     = 0x03

	socks5AddrIPv4   = 0x01
	socks5AddrDomain = 0x03
	socks5AddrIPv6   = 0x04

	socks5RepSuccess       = 0x00
	socks5RepNotAllowed    = 0x02
	socks5RepHostUnreach   = 0x04
	socks5RepCommandNotSup = 0x07
	socks5RepAddrNotSup    = 0x08
)

func SOCKS(c *conn.Conn) error {
	br := bufio.NewReaderSize(c.W, 512)
	_ = c.W.SetDeadline(time.Now().Add(15 * time.Second))

	// Peek the first byte to determine the SOCKS version.
	ver, err := br.Peek(1)
	if err != nil {
		return err
	}

	switch ver[0] {
	case socks5Version:
		return socks5(c, br)
	case socks4Version:
		return socks4(c, br)
	default:
		// Not SOCKS — log as a generic probe and close.
		buf := make([]byte, 16)
		n, _ := br.Read(buf)
		if n > 0 {
			c.Ev("command", map[string]any{
				"command": "socks: unknown version " + hexByte(ver[0]),
				"bytes":   fmt.Sprintf("%x", buf[:n]),
			})
		}
		return nil
	}
}

// socks5 handles a SOCKS5 handshake: version/methods negotiation, optional
// username/password auth, then the CONNECT request. The target host and port
// are logged and the request is refused with REP=0x02 (connection not allowed).
func socks5(c *conn.Conn, br *bufio.Reader) error {
	// 1. Greeting: VER, NMETHODS, METHODS[NMETHODS]
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return err
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return err
	}

	// Pick a method: prefer no-auth (0x00), fall back to user/pass (0x02).
	chosen := byte(socks5NoAcceptable)
	for _, m := range methods {
		if m == socks5NoAuth {
			chosen = socks5NoAuth
			break
		}
		if m == socks5UserPass {
			chosen = socks5UserPass
		}
	}
	if chosen == socks5NoAcceptable {
		c.Send([]byte{socks5Version, socks5NoAcceptable})
		return nil
	}

	// 2. Method selection reply: VER, METHOD
	if err := c.Send([]byte{socks5Version, chosen}); err != nil {
		return err
	}

	// 3. If user/pass auth was chosen, read the auth sub-negotiation and
	// log the credentials. The reply is always "failure" (0x01).
	if chosen == socks5UserPass {
		// RFC 1929: VER (1), ULEN (1), UNAME (ULEN), PLEN (1), PASSWD (PLEN)
		ah := make([]byte, 2)
		if _, err := io.ReadFull(br, ah); err != nil {
			return err
		}
		ulen := int(ah[1])
		uname := make([]byte, ulen)
		if _, err := io.ReadFull(br, uname); err != nil {
			return err
		}
		pl := make([]byte, 1)
		if _, err := io.ReadFull(br, pl); err != nil {
			return err
		}
		plen := int(pl[0])
		passwd := make([]byte, plen)
		if _, err := io.ReadFull(br, passwd); err != nil {
			return err
		}
		c.Ev("login", map[string]any{
			"user":     clip(uname, 64),
			"password": clip(passwd, 64),
		})
		// Reply: VER (1), STATUS (1); 0x01 = failure
		c.Send([]byte{0x01, 0x01})
		return nil
	}

	// 4. CONNECT request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return err
	}
	if req[0] != socks5Version {
		return nil
	}
	cmd := req[1]
	atyp := req[3]

	var host string
	var port uint16
	switch atyp {
	case socks5AddrIPv4:
		addr := make([]byte, 4)
		if _, err := io.ReadFull(br, addr); err != nil {
			return err
		}
		host = net.IP(addr).String()
		if cmd == socks5CmdUDP {
			port = 0 // UDP ASSOCIATE has no port
		} else {
			pb := make([]byte, 2)
			if _, err := io.ReadFull(br, pb); err != nil {
				return err
			}
			port = binary.BigEndian.Uint16(pb)
		}
	case socks5AddrDomain:
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return err
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, dom); err != nil {
			return err
		}
		host = string(dom)
		pb := make([]byte, 2)
		if _, err := io.ReadFull(br, pb); err != nil {
			return err
		}
		port = binary.BigEndian.Uint16(pb)
	case socks5AddrIPv6:
		addr := make([]byte, 16)
		if _, err := io.ReadFull(br, addr); err != nil {
			return err
		}
		host = net.IP(addr).String()
		pb := make([]byte, 2)
		if _, err := io.ReadFull(br, pb); err != nil {
			return err
		}
		port = binary.BigEndian.Uint16(pb)
	default:
		c.Ev("command", map[string]any{
			"command": fmt.Sprintf("socks5: unknown atyp 0x%02x", atyp),
		})
		c.Send([]byte{socks5Version, socks5RepAddrNotSup, 0, socks5AddrIPv4, 0, 0, 0, 0, 0, 0})
		return nil
	}

	cmdName := "connect"
	switch cmd {
	case socks5CmdConnect:
		cmdName = "connect"
	case socks5CmdBind:
		cmdName = "bind"
	case socks5CmdUDP:
		cmdName = "udp"
	default:
		cmdName = fmt.Sprintf("cmd_0x%02x", cmd)
	}

	fields := map[string]any{
		"version":     "5",
		"command":     cmdName,
		"target_host": clip([]byte(host), 255),
		"target_port": int(port),
	}
	c.Ev("socks", fields)

	// Reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT
	// REP=0x02: connection not allowed by ruleset.
	rep := byte(socks5RepNotAllowed)
	if cmd != socks5CmdConnect && cmd != socks5CmdBind && cmd != socks5CmdUDP {
		rep = socks5RepCommandNotSup
	}
	reply := []byte{socks5Version, rep, 0, socks5AddrIPv4, 0, 0, 0, 0, 0, 0}
	return c.Send(reply)
}

// socks4 handles the SOCKS4/4a handshake: VN, CD, DSTPORT, DSTIP, USERID, [DOMAIN].
// The target host and port are logged and the request is refused with CD=0x5B
// (request rejected or failed).
func socks4(c *conn.Conn, br *bufio.Reader) error {
	// Request: VN (1), CD (1), DSTPORT (2), DSTIP (4), USERID (NUL-terminated)
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return err
	}
	cmd := hdr[1]
	port := binary.BigEndian.Uint16(hdr[2:4])
	ip := net.IP(hdr[4:8])

	// Read the USERID (NUL-terminated string).
	var userid []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return err
		}
		if b == 0 {
			break
		}
		if len(userid) < 256 {
			userid = append(userid, b)
		}
	}

	// SOCKS4a: if DSTIP is 0.0.0.x (x != 0), the hostname follows the USERID.
	host := ip.String()
	if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
		var hostname []byte
		for {
			b, err := br.ReadByte()
			if err != nil {
				return err
			}
			if b == 0 {
				break
			}
			if len(hostname) < 256 {
				hostname = append(hostname, b)
			}
		}
		if len(hostname) > 0 {
			host = string(hostname)
		}
	}

	cmdName := "connect"
	switch cmd {
	case 0x01:
		cmdName = "connect"
	case 0x02:
		cmdName = "bind"
	default:
		cmdName = fmt.Sprintf("cmd_0x%02x", cmd)
	}

	c.Ev("socks", map[string]any{
		"version":     "4",
		"command":     cmdName,
		"target_host": clip([]byte(host), 255),
		"target_port": int(port),
		"user":        clip(userid, 64),
	})
	if len(userid) > 0 {
		c.Ev("login", map[string]any{
			"user":     clip(userid, 64),
			"password": "",
		})
	}

	// Reply: VN (0), CD (0x5B = request rejected or failed), DSTPORT, DSTIP
	reply := []byte{0x00, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	return c.Send(reply)
}

// hexByte returns the hex representation of a single byte.
func hexByte(b byte) string {
	const hexdigits = "0123456789abcdef"
	return string([]byte{hexdigits[b>>4], hexdigits[b&0x0f]})
}
