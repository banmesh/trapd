package proto

import (
	"net"
	"time"

	"trapd/internal/conn"

	ldap "github.com/vjeantet/ldapserver"
)

// LDAP handles a single LDAP connection. The ldapserver library parses the
// BER-encoded LDAP messages and calls handleBind when a BindRequest arrives.
// Simple binds are logged with their bindDN and password. Other bind methods
// are logged with their mechanism but without treating their credentials as a
// plaintext password. All binds are rejected with LDAPResultInvalidCredentials.
func LDAP(c *conn.Conn) error {
	server := ldap.NewServer()
	routes := ldap.NewRouteMux()
	routes.Bind(func(w ldap.ResponseWriter, m *ldap.Message) {
		r := m.GetBindRequest()
		// r.Name() is the bindDN (e.g. "cn=admin,dc=example,dc=com")
		user := string(r.Name())
		fields := map[string]any{
			"user":      clip([]byte(user), 128),
			"auth_type": r.AuthenticationChoice(),
		}
		if r.AuthenticationChoice() == "simple" {
			fields["password"] = clip([]byte(r.AuthenticationSimple()), 128)
		}
		c.Ev("login", fields)
		// Always reject
		res := ldap.NewBindResponse(ldap.LDAPResultInvalidCredentials)
		w.Write(res)
	})
	server.Handle(routes)

	// Serve on trapd's already-accepted connection. The library supports
	// this via Serve(net.Listener) — we wrap the single conn in a listener.
	return server.Serve(&singleConnListener{conn: &idleConn{Conn: c.W, idle: c.Idle}})
}

type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.idle))
	return c.Conn.Write(p)
}

// singleConnListener adapts a single net.Conn to net.Listener so that
// ldapserver.Serve can be called with trapd's connection.
type singleConnListener struct {
	conn net.Conn
	done bool
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.done {
		return nil, net.ErrClosed
	}
	l.done = true
	return l.conn, nil
}

func (l *singleConnListener) Close() error {
	return l.conn.Close()
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}
