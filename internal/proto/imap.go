package proto

import (
	"bytes"
	"encoding/base64"
	"strings"
	"trapd/internal/conn"
)

func IMAP(c *conn.Conn) error {
	if err := c.SendStr("* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] IMAP ready.\r\n"); err != nil {
		return err
	}
	for c.Count() {
		ln, err := c.Line()
		if err != nil {
			return err
		}
		parts := bytes.SplitN(ln, []byte(" "), 3)
		tag := "*"
		if len(parts) > 0 && len(parts[0]) > 0 {
			clean := make([]byte, 0, 16)
			for _, ch := range parts[0] {
				if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
					(ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
					clean = append(clean, ch)
					if len(clean) == 16 {
						break
					}
				}
			}
			if len(clean) > 0 {
				tag = string(clean)
			}
		}
		var cmd []byte
		if len(parts) > 1 {
			cmd = bytes.ToUpper(parts[1])
		}
		var rest []byte
		if len(parts) > 2 {
			rest = parts[2]
		}
		switch {
		case bytes.Equal(cmd, []byte("LOGIN")):
			toks := bytes.Split(rest, []byte(" "))
			var u, p []byte
			if len(toks) > 0 {
				u = bytes.Trim(toks[0], `"`)
			}
			if len(toks) > 1 {
				p = bytes.Trim(bytes.Join(toks[1:], []byte(" ")), `"`)
			}
			c.Ev("login", map[string]any{
				"user":     clip(u, 64),
				"password": clip(p, 64),
			})
			if err := c.SendStr(tag + " NO [AUTHENTICATIONFAILED] Authentication failed.\r\n"); err != nil {
				return err
			}
		case bytes.Equal(cmd, []byte("AUTHENTICATE")):
			mech, ir, _ := bytes.Cut(rest, []byte(" "))
			if strings.EqualFold(string(mech), "PLAIN") {
				if len(ir) == 0 {
					if err := c.SendStr("+ \r\n"); err != nil {
						return err
					}
					ir, err = c.Line()
					if err != nil {
						return err
					}
				}
				decoded, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(ir)))
				if derr != nil {
					decoded = nil
				}
				padded := append(append([]byte{}, decoded...), 0, 0)
				fields := bytes.SplitN(padded, []byte{0}, 4)
				var u, p []byte
				if len(fields) >= 2 {
					u = fields[1]
				}
				if len(fields) >= 3 {
					p = fields[2]
				}
				c.Ev("login", map[string]any{
					"user":     clip(u, 64),
					"password": clip(p, 64),
				})
			} else {
				c.Ev("command", map[string]any{"command": clip(ln, 128)})
			}
			if err := c.SendStr(tag + " NO [AUTHENTICATIONFAILED] Authentication failed.\r\n"); err != nil {
				return err
			}
		case bytes.Equal(cmd, []byte("CAPABILITY")):
			if err := c.SendStr("* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n" + tag + " OK done\r\n"); err != nil {
				return err
			}
		case bytes.Equal(cmd, []byte("LOGOUT")):
			return c.SendStr("* BYE\r\n" + tag + " OK done\r\n")
		default:
			c.Ev("command", map[string]any{"command": clip(ln, 128)})
			if err := c.SendStr(tag + " BAD Unknown command\r\n"); err != nil {
				return err
			}
		}
	}
	return nil
}
