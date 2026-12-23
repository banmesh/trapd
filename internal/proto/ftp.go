package proto

import (
	"bytes"

	"trapd/internal/conn"
)

func FTP(c *conn.Conn) error {
	if err := c.SendStr("220 ProFTPD Server ready.\r\n"); err != nil {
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
			clean := printable(arg, 32)
			if err := c.SendStr("331 Password required for " + clean + "\r\n"); err != nil {
				return err
			}
		case bytes.Equal(v, []byte("PASS")):
			c.Ev("login", map[string]any{
				"user":     clip(user, 64),
				"password": clip(arg, 64),
			})
			if err := c.SendStr("530 Login incorrect.\r\n"); err != nil {
				return err
			}
		case bytes.Equal(v, []byte("QUIT")):
			return c.SendStr("221 Goodbye.\r\n")
		case bytes.Equal(v, []byte("SYST")):
			if err := c.SendStr("215 UNIX Type: L8\r\n"); err != nil {
				return err
			}
		case bytes.Equal(v, []byte("FEAT")):
			if err := c.SendStr("211-Features:\r\n UTF8\r\n211 End\r\n"); err != nil {
				return err
			}
		default:
			c.Ev("command", map[string]any{"command": clip(ln, 128)})
			if len(v) == 0 {
				if err := c.SendStr("500 Unknown command.\r\n"); err != nil {
					return err
				}
			} else {
				if err := c.SendStr("530 Please login with USER and PASS.\r\n"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
