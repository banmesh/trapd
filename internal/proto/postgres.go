package proto

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"trapd/internal/conn"
)

func Postgres(c *conn.Conn) error {
	for i := 0; i < 3; i++ {
		if !c.Count() {
			return nil
		}
		hdr, err := c.RD(8)
		if err != nil {
			return err
		}
		length := binary.BigEndian.Uint32(hdr[:4])
		code := binary.BigEndian.Uint32(hdr[4:])
		if length < 8 || length > 2048 {
			c.Ev("command", map[string]any{"command": "junk:" + hex.EncodeToString(hdr)})
			return nil
		}
		switch code {
		case 80877103, 80877104: // SSLRequest, GSSENCRequest
			if err := c.Send([]byte("N")); err != nil {
				return err
			}
			continue
		case 80877102: // CancelRequest
			return nil
		}
		var body []byte
		if length > 8 {
			body, err = c.RD(int(length) - 8)
			if err != nil {
				return err
			}
		}
		parts := bytes.Split(body, []byte{0})
		kv := map[string][]byte{}
		for j := 0; j+1 < len(parts); j += 2 {
			kv[string(parts[j])] = parts[j+1]
		}
		user := kv["user"]
		db := kv["database"]
		if len(db) == 0 {
			db = user
		}
		// AuthenticationCleartextPassword: 'R' + length 8 + code 3
		req := make([]byte, 9)
		req[0] = 'R'
		binary.BigEndian.PutUint32(req[1:5], 8)
		binary.BigEndian.PutUint32(req[5:9], 3)
		if err := c.Send(req); err != nil {
			return err
		}
		h, err := c.RD(5)
		if err != nil || h[0] != 'p' {
			c.Ev("command", map[string]any{
				"command": fmt.Sprintf("startup user=%s db=%s", clip(user, 32), clip(db, 32)),
			})
			return nil
		}
		plen := int(binary.BigEndian.Uint32(h[1:5])) - 4
		if plen < 1 || plen > 256 {
			return nil
		}
		pw, err := c.RD(plen)
		if err != nil {
			return err
		}
		pw = bytes.TrimRight(pw, "\x00")
		c.Ev("login", map[string]any{
			"user":     clip(user, 64),
			"password": clip(pw, 64),
			"database": clip(db, 64),
		})
		msgText := fmt.Sprintf(`password authentication failed for user "%s"`, printable(user, 32))
		fields := []byte("SFATAL\x00VFATAL\x00C28P01\x00M")
		fields = append(fields, msgText...)
		fields = append(fields, 0, 0)
		errBuf := make([]byte, 5+len(fields))
		errBuf[0] = 'E'
		binary.BigEndian.PutUint32(errBuf[1:5], uint32(4+len(fields)))
		copy(errBuf[5:], fields)
		return c.Send(errBuf)
	}
	return nil
}
