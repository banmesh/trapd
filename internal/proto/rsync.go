package proto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"

	"trapd/internal/conn"
)

// Rsync emulates an rsync daemon (tcp/873) with one password-protected module.
// The client never sends the password, only base64(digest(password+challenge)),
// so we log that as a crackable hash.
func Rsync(c *conn.Conn) error {
	// No digest list in the greeting: protocol 31 clients then use MD5.
	if err := c.SendStr("@RSYNCD: 31.0\n"); err != nil {
		return err
	}
	ln, err := c.Line()
	if err != nil {
		return err
	}
	ver, ok := bytes.CutPrefix(ln, []byte("@RSYNCD: "))
	if !ok {
		c.Ev("command", map[string]any{"command": clip(ln, 128)})
		return nil
	}
	major, _, _ := bytes.Cut(ver, []byte("."))
	major, _, _ = bytes.Cut(major, []byte(" "))
	proto, _ := strconv.Atoi(string(major))

	if !c.Count() {
		return nil
	}
	mod, err := c.Line()
	if err != nil {
		return err
	}
	if len(mod) == 0 || string(mod) == "#list" {
		c.Ev("command", map[string]any{"command": "rsync list"})
		return c.SendStr("backup         \tNightly backups\n@RSYNCD: EXIT\n")
	}
	c.Ev("command", map[string]any{"command": "rsync module " + clip(mod, 64)})

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	challenge := base64.RawStdEncoding.EncodeToString(raw)
	if err := c.SendStr("@RSYNCD: AUTHREQD " + challenge + "\n"); err != nil {
		return err
	}
	ln, err = c.Line()
	if err != nil {
		return err
	}
	user, resp, _ := bytes.Cut(ln, []byte(" "))
	fields := map[string]any{
		"user":     clip(user, 64),
		"password": "",
		"module":   clip(mod, 64),
	}
	if digest, err := base64.RawStdEncoding.DecodeString(string(resp)); err == nil && len(digest) > 0 && len(digest) <= 64 {
		h := hex.EncodeToString(digest)
		fields["hash"] = h
		// md5($pass.$salt) = hashcat -m 10. Older protocols use a salted MD4 variant.
		if proto >= 30 && len(digest) == 16 {
			fields["hashcat"] = h + ":" + challenge
		}
	}
	c.Ev("login", fields)
	return c.SendStr(fmt.Sprintf("@ERROR: auth failed on module %s\n", printable(mod, 64)))
}
