package proto

import (
	"crypto/rand"
	"encoding/hex"
	"strings"

	"trapd/internal/conn"
)

func VNC(c *conn.Conn) error {
	if err := c.SendStr("RFB 003.008\n"); err != nil {
		return err
	}
	ver, err := c.RD(12)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(ver), "RFB ") {
		c.Ev("command", map[string]any{"command": "junk:" + hex.EncodeToString(ver)})
		return nil
	}
	// One security type: VNC authentication (2).
	if err := c.Send([]byte{0x01, 0x02}); err != nil {
		return err
	}
	sel, err := c.RD(1)
	if err != nil {
		return err
	}
	if sel[0] != 0x02 {
		c.Ev("command", map[string]any{"command": "sectype:" + string(rune('0'+sel[0]))})
		return nil
	}
	challenge := make([]byte, 16)
	if _, err := rand.Read(challenge); err != nil {
		return err
	}
	if err := c.Send(challenge); err != nil {
		return err
	}
	resp, err := c.RD(16)
	if err != nil {
		return err
	}
	c.Ev("login", map[string]any{
		"user":     "",
		"password": "",
		"hash":     hex.EncodeToString(resp),
	})
	reason := []byte("Authentication failure")
	out := make([]byte, 8+len(reason))
	out[0] = 0
	out[1] = 0
	out[2] = 0
	out[3] = 1 // security result = 1 (failed)
	out[4] = byte(len(reason) >> 24)
	out[5] = byte(len(reason) >> 16)
	out[6] = byte(len(reason) >> 8)
	out[7] = byte(len(reason))
	copy(out[8:], reason)
	return c.Send(out)
}
