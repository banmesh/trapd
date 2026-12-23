package proto

import (
	"bytes"

	"trapd/internal/conn"
)

func Memcached(c *conn.Conn) error {
	for c.Count() {
		ln, err := c.Line()
		if err != nil {
			return err
		}
		verb, _, _ := bytes.Cut(ln, []byte(" "))
		v := bytes.ToLower(verb)
		if bytes.Equal(v, []byte("quit")) {
			return nil
		}
		c.Ev("command", map[string]any{"command": clip(ln, 128)})
		if bytes.Equal(v, []byte("version")) {
			if err := c.SendStr("VERSION 1.6.21\r\n"); err != nil {
				return err
			}
		} else {
			if err := c.SendStr("ERROR\r\n"); err != nil {
				return err
			}
		}
	}
	return nil
}
