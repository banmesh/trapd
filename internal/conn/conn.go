package conn

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"time"

	"trapd/internal/log"
)

const LineLimit = 1024

var ErrLineTooLong = errors.New("line too long")

type Conn struct {
	R        *bufio.Reader
	W        net.Conn
	Service  string
	Port     int
	IP       string
	Sport    int
	Idle     time.Duration
	MaxCmds  int
	Hostname string
	Logger   *log.Logger
	cmds     int
}

func New(nc net.Conn, service string, port int, idle time.Duration, maxCmds int, hostname string, lg *log.Logger) *Conn {
	ip, sport := "?", 0
	if a, ok := nc.RemoteAddr().(*net.TCPAddr); ok {
		ip, sport = a.IP.String(), a.Port
	}
	return &Conn{
		R:        bufio.NewReaderSize(nc, LineLimit),
		W:        nc,
		Service:  service,
		Port:     port,
		IP:       ip,
		Sport:    sport,
		Idle:     idle,
		MaxCmds:  maxCmds,
		Hostname: hostname,
		Logger:   lg,
	}
}

func (c *Conn) Ev(event string, fields map[string]any) {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["service"] = c.Service
	fields["port"] = c.Port
	fields["src_ip"] = c.IP
	fields["src_port"] = c.Sport
	c.Logger.Event(event, fields)
}

func (c *Conn) Send(b []byte) error {
	// SetWriteDeadline only errors on a closed conn; the Write below will surface
	// that, so the deadline error is safe to discard.
	_ = c.W.SetWriteDeadline(time.Now().Add(c.Idle))
	_, err := c.W.Write(b)
	return err
}

func (c *Conn) SendStr(s string) error { return c.Send([]byte(s)) }

// Line reads one line (terminator stripped). Errors on close, idle timeout, or
// a line longer than LineLimit — same semantics as Python's Conn.line().
func (c *Conn) Line() ([]byte, error) {
	_ = c.W.SetReadDeadline(time.Now().Add(c.Idle))
	raw, err := c.R.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	if len(raw) > LineLimit {
		return nil, ErrLineTooLong
	}
	return bytes.TrimRight(raw, "\r\n"), nil
}

// RD reads exactly n bytes, or errors on close/idle.
func (c *Conn) RD(n int) ([]byte, error) {
	_ = c.W.SetReadDeadline(time.Now().Add(c.Idle))
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.R, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (c *Conn) Count() bool {
	c.cmds++
	return c.cmds <= c.MaxCmds
}
