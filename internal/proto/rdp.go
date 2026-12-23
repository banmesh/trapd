package proto

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"

	"trapd/internal/conn"
)

func RDP(c *conn.Conn) error {
	hdr, err := c.RD(4)
	if err != nil {
		return err
	}
	if hdr[0] != 3 {
		c.Ev("command", map[string]any{"command": "junk:" + hex.EncodeToString(hdr)})
		return nil
	}
	size := int(binary.BigEndian.Uint16(hdr[2:4]))
	if size < 7 || size > 512 {
		return nil
	}
	body, err := c.RD(size - 4)
	if err != nil {
		return err
	}
	if i := bytes.Index(body, []byte("mstshash=")); i >= 0 {
		rest := body[i+9:]
		j := bytes.Index(rest, []byte("\r\n"))
		var user []byte
		if j > 0 {
			user = rest[:j]
		} else {
			user = rest
		}
		c.Ev("login", map[string]any{
			"user":     clip(user, 64),
			"password": "",
		})
	} else {
		c.Ev("command", map[string]any{"command": "rdp-connect"})
	}
	// X.224 negotiation failure (19 bytes), same as Python.
	resp := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00,
		0x12, 0x34, 0x00,
		0x03, 0x00, 0x08, 0x00,
		0x05, 0x00, 0x00, 0x00,
	}
	return c.Send(resp)
}
