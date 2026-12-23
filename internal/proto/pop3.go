package proto

import (
	"bytes"
	"fmt"
	"time"

	"trapd/internal/conn"
)

func POP3(c *conn.Conn) error {
	// Python uses the hostname in the banner via the host global; here we pass it
	// through Conn indirectly — see main.go where Hostname is stored on Conn.
	banner := fmt.Sprintf("+OK POP3 server ready <%d.%s>\r\n", time.Now().Unix(), c.Hostname)
	if err := c.SendStr(banner); err != nil {
		return err
	}
	var user []byte
	for c.Count() {
		ln, err := c.Line()
		if err != nil {
			return err
		}
		verb, arg, _ := bytes.Cut(ln, []byte(" "))
		v := bytes.ToUpper(verb)
		switch {
		case bytes.Equal(v, []byte("USER")):
			user = arg
			if err := c.SendStr("+OK\r\n"); err != nil {
				return err
			}
		case bytes.Equal(v, []byte("PASS")):
			c.Ev("login", map[string]any{
				"user":     clip(user, 64),
				"password": clip(arg, 64),
			})
			if err := c.SendStr("-ERR [AUTH] Authentication failed.\r\n"); err != nil {
				return err
			}
		case bytes.Equal(v, []byte("APOP")):
			u, digest, _ := bytes.Cut(arg, []byte(" "))
			c.Ev("login", map[string]any{
				"user":     clip(u, 64),
				"password": clip(digest, 64),
			})
			if err := c.SendStr("-ERR [AUTH] Authentication failed.\r\n"); err != nil {
				return err
			}
		case bytes.Equal(v, []byte("CAPA")):
			if err := c.SendStr("+OK\r\nUSER\r\nTOP\r\nUIDL\r\n.\r\n"); err != nil {
				return err
			}
		case bytes.Equal(v, []byte("QUIT")):
			return c.SendStr("+OK Bye\r\n")
		default:
			c.Ev("command", map[string]any{"command": clip(ln, 128)})
			if err := c.SendStr("-ERR Unknown command.\r\n"); err != nil {
				return err
			}
		}
	}
	return nil
}
