package proto

import (
	"encoding/binary"
	"encoding/hex"
	"unicode/utf16"

	"trapd/internal/conn"
)

const (
	tdsResponse = 0x04
	tdsLogin7   = 0x10
	tdsPrelogin = 0x12

	tdsMaxMsg = 16 << 10
)

// MSSQL emulates SQL Server (tcp/1433). PRELOGIN is answered with "encryption
// not supported", so the client sends LOGIN7 in the clear. LOGIN7 passwords are
// only obfuscated, which gives us the plaintext. Always fails with error 18456.
func MSSQL(c *conn.Conn) error {
	for i := 0; i < 3; i++ {
		if !c.Count() {
			return nil
		}
		typ, body, err := tdsRead(c)
		if err != nil {
			return err
		}
		switch typ {
		case tdsPrelogin:
			if err := c.Send(tdsPacket(tdsPreloginReply())); err != nil {
				return err
			}
		case tdsLogin7:
			return tdsLogin(c, body)
		default:
			// 0x16 = bare TLS ClientHello (TDS 8.0 "strict" encryption).
			c.Ev("command", map[string]any{"command": "tds junk type:" + hex.EncodeToString([]byte{typ})})
			return nil
		}
	}
	return nil
}

// tdsRead reassembles one TDS message. An oversized or malformed one is
// returned with a nil body so the caller can log its type.
func tdsRead(c *conn.Conn) (byte, []byte, error) {
	var body []byte
	for i := 0; i < 8; i++ {
		hdr, err := c.RD(8)
		if err != nil {
			return 0, nil, err
		}
		typ, last := hdr[0], hdr[1]&0x01 != 0
		n := int(binary.BigEndian.Uint16(hdr[2:4])) - 8
		if (typ != tdsPrelogin && typ != tdsLogin7) || n < 0 || len(body)+n > tdsMaxMsg {
			return typ, nil, nil
		}
		if n > 0 {
			part, err := c.RD(n)
			if err != nil {
				return 0, nil, err
			}
			body = append(body, part...)
		}
		if last {
			return typ, body, nil
		}
	}
	return 0, nil, nil
}

// tdsPacket wraps a server response. All our replies fit in one packet.
func tdsPacket(body []byte) []byte {
	p := []byte{tdsResponse, 0x01, 0, 0, 0, 0, 1, 0}
	binary.BigEndian.PutUint16(p[2:], uint16(8+len(body)))
	return append(p, body...)
}

func tdsPreloginReply() []byte {
	// token, offset (BE), length (BE); offsets count from the start of the body.
	return []byte{
		0x00, 0, 16, 0, 6, // VERSION
		0x01, 0, 22, 0, 1, // ENCRYPTION
		0x04, 0, 23, 0, 1, // MARS
		0xff,
		15, 0, 0x07, 0xd0, 0, 0, // 15.0.2000 (SQL Server 2019)
		0x02, // ENCRYPT_NOT_SUP
		0x00, // MARS off
	}
}

func tdsLogin(c *conn.Conn, b []byte) error {
	if len(b) < 94 {
		c.Ev("command", map[string]any{"command": "tds bad login7"})
		return nil
	}
	// field returns the raw UTF-16LE bytes for the offset/length pair at "at".
	field := func(at int) []byte {
		off := int(binary.LittleEndian.Uint16(b[at:]))
		n := 2 * int(binary.LittleEndian.Uint16(b[at+2:]))
		if n > 256 || off+n > len(b) {
			return nil
		}
		return b[off : off+n]
	}
	host, user, app := tdsString(field(36)), tdsString(field(40)), tdsString(field(48))
	db := tdsString(field(68))

	if b[25]&0x80 != 0 { // fIntSecurity: Windows auth, no SQL password
		c.Ev("command", map[string]any{"command": "tds sspi login host=" + host + " app=" + app})
	} else {
		pw := append([]byte(nil), field(44)...)
		for i, x := range pw {
			x ^= 0xa5
			pw[i] = x<<4 | x>>4
		}
		c.Ev("login", map[string]any{
			"user":     user,
			"password": tdsString(pw),
			"database": db,
			"client":   host,
			"app":      app,
		})
	}

	// ERROR token (18456) followed by DONE with the error bit set.
	msg := utf16.Encode([]rune("Login failed for user '" + user + "'."))
	e := binary.LittleEndian.AppendUint32(nil, 18456)
	e = append(e, 1, 14) // state, severity
	e = binary.LittleEndian.AppendUint16(e, uint16(len(msg)))
	for _, u := range msg {
		e = binary.LittleEndian.AppendUint16(e, u)
	}
	e = append(e, 0, 0)       // server name, proc name
	e = append(e, 1, 0, 0, 0) // line number

	out := []byte{0xaa}
	out = binary.LittleEndian.AppendUint16(out, uint16(len(e)))
	out = append(out, e...)
	out = append(out, 0xfd, 0x02, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) // DONE
	return c.Send(tdsPacket(out))
}

// tdsString decodes UTF-16LE and caps the result at 64 characters.
func tdsString(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	r := utf16.Decode(u)
	if len(r) > 64 {
		r = r[:64]
	}
	return string(r)
}
