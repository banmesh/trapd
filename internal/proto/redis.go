package proto

import (
	"bytes"
	"strconv"

	"trapd/internal/conn"
)

func Redis(c *conn.Conn) error {
	for c.Count() {
		ln, err := c.Line()
		if err != nil {
			return err
		}
		var args [][]byte
		if bytes.HasPrefix(ln, []byte("*")) {
			n, err := strconv.Atoi(string(ln[1:]))
			if err != nil || n <= 0 || n > 16 {
				return nil
			}
			for i := 0; i < n; i++ {
				hdr, err := c.Line()
				if err != nil || !bytes.HasPrefix(hdr, []byte("$")) {
					return nil
				}
				size, err := strconv.Atoi(string(hdr[1:]))
				if err != nil || size < 0 || size > 512 {
					return nil
				}
				data, err := c.RD(size + 2)
				if err != nil {
					return err
				}
				args = append(args, data[:size])
			}
		} else {
			args = bytes.Split(ln, []byte(" "))
		}
		if len(args) == 0 || len(args[0]) == 0 {
			continue
		}
		name := bytes.ToUpper(args[0])
		switch {
		case bytes.Equal(name, []byte("AUTH")):
			switch {
			case len(args) >= 3:
				c.Ev("login", map[string]any{
					"user":     clip(args[1], 64),
					"password": clip(args[2], 64),
				})
			case len(args) == 2:
				c.Ev("login", map[string]any{
					"user":     "default",
					"password": clip(args[1], 64),
				})
			}
			if err := c.SendStr("-WRONGPASS invalid username-password pair or user is disabled.\r\n"); err != nil {
				return err
			}
		case bytes.Equal(name, []byte("QUIT")):
			return c.SendStr("+OK\r\n")
		default:
			c.Ev("command", map[string]any{"command": clip(bytes.Join(args, []byte(" ")), 128)})
			if err := c.SendStr("-NOAUTH Authentication required.\r\n"); err != nil {
				return err
			}
		}
	}
	return nil
}
