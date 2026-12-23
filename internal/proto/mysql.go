package proto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"trapd/internal/conn"
)

func MySQL(c *conn.Conn) error {
	scramble := make([]byte, 20)
	if _, err := rand.Read(scramble); err != nil {
		return err
	}
	for i := range scramble {
		if scramble[i] == 0 {
			scramble[i] = 1
		}
	}

	// Build greeting packet body.
	var body bytes.Buffer
	body.WriteByte(0x0a)
	body.WriteString("5.7.42-0ubuntu0.18.04.1")
	body.WriteByte(0)
	// connection id (1234)
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], 1234)
	body.Write(u32[:])
	body.Write(scramble[:8])
	body.WriteByte(0)
	// capability flags lower 2 bytes 0xf7ff
	binary.LittleEndian.PutUint16(u32[:2], 0xf7ff)
	body.Write(u32[:2])
	// charset 0x21
	body.WriteByte(0x21)
	// status flags 2
	binary.LittleEndian.PutUint16(u32[:2], 2)
	body.Write(u32[:2])
	// capability flags upper 2 bytes 0x81ff
	binary.LittleEndian.PutUint16(u32[:2], 0x81ff)
	body.Write(u32[:2])
	// auth plugin data length 0x15
	body.WriteByte(0x15)
	// reserved 10 zero bytes
	body.Write(make([]byte, 10))
	// second half of scramble + nul
	body.Write(scramble[8:])
	body.WriteByte(0)
	// auth plugin name
	body.WriteString("mysql_native_password")
	body.WriteByte(0)

	pkt := body.Bytes()
	hdr := make([]byte, 4)
	hdr[0] = byte(len(pkt))
	hdr[1] = byte(len(pkt) >> 8)
	hdr[2] = byte(len(pkt) >> 16)
	hdr[3] = 0
	if err := c.Send(hdr); err != nil {
		return err
	}
	if err := c.Send(pkt); err != nil {
		return err
	}

	// Read client login packet header (4 bytes).
	ph, err := c.RD(4)
	if err != nil {
		return err
	}
	size := int(ph[0]) | int(ph[1])<<8 | int(ph[2])<<16
	if size <= 32 || size > 1024 {
		c.Ev("command", map[string]any{"command": "junk:" + hex.EncodeToString(ph)})
		return nil
	}
	pkt2, err := c.RD(size)
	if err != nil {
		return err
	}
	// MySQL 4.1+ client login: 4 header bytes, 32-byte fixed portion, then
	// NUL-terminated user, then length-prefixed auth response.
	// Python's code approximates: user = pkt[32:end] where end is first NUL at/after 32.
	end := bytes.IndexByte(pkt2[32:], 0)
	var user, auth []byte
	if end > 0 {
		end += 32
		user = pkt2[32:end]
		if end+1 < len(pkt2) {
			alen := int(pkt2[end+1])
			start := end + 2
			stop := start + alen
			if stop > len(pkt2) {
				stop = len(pkt2)
			}
			auth = pkt2[start:stop]
		}
	}
	c.Ev("login", map[string]any{
		"user":     clip(user, 64),
		"password": "",
		"hash":     hex.EncodeToString(auth),
	})

	text := fmt.Sprintf("Access denied for user '%s'@'localhost' (using password: YES)", printable(user, 32))
	errpkt := []byte{0xff, 0x15, 0x04} // 1045 little-endian
	errpkt = append(errpkt, []byte("#28000")...)
	errpkt = append(errpkt, text...)
	rh := make([]byte, 4)
	rh[0] = byte(len(errpkt))
	rh[1] = byte(len(errpkt) >> 8)
	rh[2] = byte(len(errpkt) >> 16)
	rh[3] = 2
	if err := c.Send(rh); err != nil {
		return err
	}
	return c.Send(errpkt)
}
