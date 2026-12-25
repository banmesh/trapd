package proto

import (
	"encoding/hex"
	"trapd/internal/conn"
)

// Raw captures the first bytes of a connection on an arbitrary TCP port and
// logs them as hex + printable ASCII, then closes. No response is sent.
// Use for ports outside the fixed protocol list (8080, 9200, 27017, ...).
func Raw(c *conn.Conn) error {
	buf := make([]byte, 256)
	n, err := c.R.Read(buf)
	if err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	c.Ev("raw", map[string]any{
		"bytes":     hex.EncodeToString(buf[:n]),
		"printable": printable(buf[:n], 256),
	})
	return nil
}
