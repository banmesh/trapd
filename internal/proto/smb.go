// smb.go — SMB2 honeypot handler for trapd.
//
// Derived from the Honeypot64 SMB trap in github.com/ipv64net/node64
// (Apache License 2.0). Original copyright: ipv64net / Node64 contributors.
//
// Modified by: banmesh
// Modifications: adapted from Node64's *trapConn/*Sensor to trapd's
// *conn.Conn and c.Ev logging; added NetNTLMv2 hashcat capture; removed
// the tries counter; changed break to labeled break loop.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package proto

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"strings"
	"time"
	"unicode/utf16"

	"trapd/internal/conn"
)

// SMB trap constants
const (
	smb1Negotiate    = 0x72
	smb2Negotiate    = 0
	smb2SessionSetup = 1

	smb2Dialect202  = 0x0202
	smb2Dialect210  = 0x0210
	smb2DialectWild = 0x02ff

	smbStatusMoreProcessing = 0xC0000016
	smbStatusLogonFailure   = 0xC000006D
	smbStatusAccessDenied   = 0xC0000022
	smbStatusSessionDeleted = 0xC0000203
	smbStatusNotSupported   = 0xC00000BB
	smbStatusInvalidParam   = 0xC000000D

	smbNTLMSig = "NTLMSSP\x00"

	smbNTLMUnicode       = 0x00000001
	smbNTLMOEM           = 0x00000002
	smbNTLMRequestTarget = 0x00000004
	smbNTLMSign          = 0x00000010
	smbNTLMSeal          = 0x00000020
	smbNTLMNTLM          = 0x00000200
	smbNTLMAnonymous     = 0x00000800
	smbNTLMAlwaysSign    = 0x00008000
	smbNTLMTargetServer  = 0x00020000
	smbNTLMExtSession    = 0x00080000
	smbNTLMTargetInfo    = 0x00800000
	smbNTLMVersion       = 0x02000000
	smbNTLM128           = 0x20000000
	smbNTLMKeyExch       = 0x40000000
	smbNTLM56            = 0x80000000

	SMBWait     = 15 * time.Second
	SMBTotal    = 30 * time.Second
	SMBMax      = 64 << 10
	SMBMsgs     = 8
	SMBDialects = 8
	SMBDialect  = 32
	SMBField    = 512
	SMBUser     = 160
	PlainClient = 64
)

var (
	smbOIDSPNEGO = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	smbOIDNTLM   = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
)

type SMB2Head struct {
	charge    uint16
	cmd       uint16
	msgID     uint64
	pid, tree uint32
	session   uint64
}

type SMBAuth struct {
	domain, user, host string
	nt                 []byte // raw NT response bytes (not just length)
	anonymous          bool
}

// kind returns "ntlmv2" (NT response > 24 bytes), "ntlmv1" (24 bytes), or
// "ntlm" for anything else.
func (m SMBAuth) kind() string {
	switch {
	case len(m.nt) > 24:
		return "ntlmv2"
	case len(m.nt) == 24:
		return "ntlmv1"
	}
	return "ntlm"
}

// SMB is the trapd handler for SMB2 (port 445). It replies to NEGOTIATE with
// SMB 2.1 (or 2.0.2 if only that is offered), sends an NTLMSSP CHALLENGE on
// SESSION_SETUP, and on the AUTHENTICATE message logs a login event with the
// username, domain, workstation, and (for NTLMv2) the crackable hashcat
// format, then always replies STATUS_LOGON_FAILURE.
func SMB(c *conn.Conn) error {
	br := bufio.NewReaderSize(c.W, 1024)
	end := time.Now().Add(SMBTotal)
	deadline := func() {
		t := time.Now().Add(SMBWait)
		if t.After(end) {
			t = end
		}
		_ = c.W.SetDeadline(t)
	}
	var notes []string
	var serverChallenge [8]byte
	note := func(v string) {
		if len(notes) < SMBMsgs {
			notes = append(notes, v)
		}
	}
	send := func(msg []byte) bool {
		deadline()
		return c.Send(SMBFrame(msg)) == nil
	}

	// Stable per-sensor GUID derived from the hostname.
	h, _ := os.Hostname()
	sum := sha256.Sum256([]byte(h + "smb-guid"))
	var guid [16]byte
	copy(guid[:], sum[:])

loop:
	for n := 0; n < SMBMsgs; n++ {
		deadline()
		msg, why := SMBRead(br, nil)
		if msg == nil {
			if why != "" {
				note(why)
			}
			break
		}
		switch {
		case bytes.HasPrefix(msg, []byte("\xffSMB")):
			cmd, dialects, multi, ok := SMB1Parse(msg)
			if !ok {
				note("smb1: bad packet")
				break loop
			}
			if cmd != smb1Negotiate {
				note(fmt.Sprintf("smb1 cmd=0x%02x", cmd))
				break loop
			}
			note(strings.TrimSpace("smb1 negotiate " + strings.Join(dialects, ",")))
			if multi == 0 {
				break loop
			}
			if !send(SMB2NegotiateReply(SMB2Head{}, multi, guid, time.Now())) {
				break loop
			}
		case bytes.HasPrefix(msg, []byte("\xfeSMB")):
			h, ok := SMB2Parse(msg)
			if !ok {
				note("smb2: bad packet")
				break loop
			}
			switch h.cmd {
			case smb2Negotiate:
				dialects, ok := SMB2Dialects(msg)
				if !ok {
					note("smb2: bad negotiate")
					break
				}
				notes = append(notes[:0], "smb2 negotiate dialects="+SMB2DialectList(dialects))
				v := SMB2Pick(dialects)
				if v == 0 {
					send(SMB2Error(h, smbStatusNotSupported))
					break loop
				}
				if !send(SMB2NegotiateReply(h, v, guid, time.Now())) {
					break loop
				}
			case smb2SessionSetup:
				sec, _ := SMB2Security(msg)
				tok := SMBNTLMFind(sec)
				raw := len(tok) > 0 && len(tok) == len(sec)
				switch SMBNTLMType(tok) {
				case 1:
					note("ntlm negotiate")
					if h.session == 0 {
						h.session = 1 + rand.Uint64N(1<<48)
					}
					binary.LittleEndian.PutUint64(serverChallenge[:], rand.Uint64())
					out := SMBNTLMChallenge(SMBNTLMFlags(tok), serverChallenge, "TRAPD", "WORKGROUP", time.Now())
					if !raw {
						out = SMBNegResp(out)
					}
					if !send(SMB2SessionReply(h, out)) {
						break loop
					}
				case 3:
					m, ok := SMBNTLMAuth(tok)
					if !ok {
						note("ntlm: bad authenticate")
						send(SMB2Error(h, smbStatusInvalidParam))
						break loop
					}
					if m.anonymous {
						c.Ev("command", map[string]any{
							"command": "smb anonymous",
							"client":  clip([]byte(m.host), 64),
						})
					} else {
						user := m.user
						if m.domain != "" {
							user = m.domain + `\` + m.user
						}
						fields := map[string]any{
							"user":        clip([]byte(user), 160),
							"password":    "",
							"domain":      clip([]byte(m.domain), 64),
							"workstation": clip([]byte(m.host), 64),
							"hash":        hex.EncodeToString(m.nt),
							"detail":      m.kind(),
						}
						if m.kind() == "ntlmv2" && len(m.nt) > 16 {
							fields["hashcat"] = fmt.Sprintf("%s::%s:%x:%x:%x",
								m.user, m.domain, serverChallenge, m.nt[:16], m.nt[16:])
						}
						c.Ev("login", fields)
					}
					if len(notes) > 0 {
						c.Ev("command", map[string]any{
							"command": clip([]byte(strings.Join(notes, " ")), 512),
						})
					}
					send(SMB2Error(h, smbStatusLogonFailure))
					return nil
				default:
					note("session-setup")
					send(SMB2Error(h, smbStatusInvalidParam))
				}
			default:
				note(fmt.Sprintf("cmd=0x%04x", h.cmd))
				status := uint32(smbStatusAccessDenied)
				if h.session != 0 {
					status = smbStatusSessionDeleted
				}
				send(SMB2Error(h, status))
			}
		default:
			note("smb: unknown protocol")
			break loop
		}
	}
	if len(notes) > 0 {
		c.Ev("command", map[string]any{
			"command": clip([]byte(strings.Join(notes, " ")), 512),
		})
	}
	return nil
}

// --- Protocol helpers (copied from the honeypot package, unchanged) ---

func SMBFrameLen(h [4]byte) (n int, why string) {
	if h[0] != 0 {
		return 0, fmt.Sprintf("smb: netbios 0x%02x", h[0])
	}
	n = int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if n > SMBMax {
		return 0, "smb: frame too long"
	}
	if n < 4 {
		return 0, "smb: short frame"
	}
	return n, ""
}

func SMBFrame(msg []byte) []byte {
	p := make([]byte, 4, 4+len(msg))
	p[1], p[2], p[3] = byte(len(msg)>>16), byte(len(msg)>>8), byte(len(msg))
	return append(p, msg...)
}

func SMBRead(br *bufio.Reader, head *[]byte) (msg []byte, why string) {
	var h [4]byte
	n, err := io.ReadFull(br, h[:])
	if head != nil {
		more, _ := br.Peek(min(br.Buffered(), 4096-n))
		*head = append(append([]byte(nil), h[:n]...), more...)
	}
	if err != nil {
		if n == 0 {
			return nil, ""
		}
		return nil, "smb: short frame"
	}
	size, why := SMBFrameLen(h)
	if why != "" {
		return nil, why
	}
	var b bytes.Buffer
	if _, err := io.CopyN(&b, br, int64(size)); err != nil {
		return nil, "smb: short frame"
	}
	return b.Bytes(), ""
}

func SMB1Parse(msg []byte) (cmd byte, dialects []string, multi uint16, ok bool) {
	if len(msg) < 5 || string(msg[:4]) != "\xffSMB" {
		return 0, nil, 0, false
	}
	cmd = msg[4]
	if cmd != smb1Negotiate {
		return cmd, nil, 0, true
	}
	if len(msg) < 33 {
		return cmd, nil, 0, false
	}
	at := 33 + 2*int(msg[32])
	if at+2 > len(msg) {
		return cmd, nil, 0, false
	}
	data := msg[at+2:]
	if n := int(binary.LittleEndian.Uint16(msg[at:])); n < len(data) {
		data = data[:n]
	}
	for len(data) > 0 && data[0] == 0x02 {
		d, rest, _ := bytes.Cut(data[1:], []byte{0})
		switch string(d) {
		case "SMB 2.???":
			multi = smb2DialectWild
		case "SMB 2.002":
			if multi == 0 {
				multi = smb2Dialect202
			}
		}
		if len(dialects) < SMBDialects {
			dialects = append(dialects, PlainClip(string(d), SMBDialect))
		}
		data = rest
	}
	return cmd, dialects, multi, true
}

func SMB2Parse(msg []byte) (h SMB2Head, ok bool) {
	if len(msg) < 64 || string(msg[:4]) != "\xfeSMB" || binary.LittleEndian.Uint16(msg[4:]) != 64 {
		return h, false
	}
	h.charge = binary.LittleEndian.Uint16(msg[6:])
	h.cmd = binary.LittleEndian.Uint16(msg[12:])
	h.msgID = binary.LittleEndian.Uint64(msg[24:])
	h.pid = binary.LittleEndian.Uint32(msg[32:])
	h.tree = binary.LittleEndian.Uint32(msg[36:])
	h.session = binary.LittleEndian.Uint64(msg[40:])
	return h, true
}

func SMB2Dialects(msg []byte) ([]uint16, bool) {
	if len(msg) < 64+36 {
		return nil, false
	}
	n := min(int(binary.LittleEndian.Uint16(msg[64+2:])), (len(msg)-64-36)/2, 32)
	d := make([]uint16, n)
	for i := range d {
		d[i] = binary.LittleEndian.Uint16(msg[64+36+2*i:])
	}
	return d, true
}

func SMB2DialectList(d []uint16) string {
	var b strings.Builder
	for i, v := range d[:min(len(d), SMBDialects)] {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%04x", v)
	}
	return b.String()
}

func SMB2Pick(d []uint16) uint16 {
	var v uint16
	for _, x := range d {
		switch x {
		case smb2Dialect210:
			return smb2Dialect210
		case smb2Dialect202:
			v = smb2Dialect202
		}
	}
	return v
}

func SMB2Security(msg []byte) ([]byte, bool) {
	if len(msg) < 64+24 {
		return nil, false
	}
	off, n := int(binary.LittleEndian.Uint16(msg[64+12:])), int(binary.LittleEndian.Uint16(msg[64+14:]))
	if n == 0 {
		return nil, true
	}
	if off < 64+24 || off+n > len(msg) {
		return nil, false
	}
	return msg[off : off+n], true
}

func SMBNTLMFind(sec []byte) []byte {
	i := bytes.Index(sec, []byte(smbNTLMSig))
	if i < 0 {
		return nil
	}
	return sec[i:]
}

func SMBNTLMType(b []byte) uint32 {
	if len(b) < 12 || string(b[:8]) != smbNTLMSig {
		return 0
	}
	return binary.LittleEndian.Uint32(b[8:])
}

func SMBNTLMFlags(b []byte) uint32 {
	if SMBNTLMType(b) != 1 || len(b) < 16 {
		return 0
	}
	return binary.LittleEndian.Uint32(b[12:])
}

func SMBNTLMAuth(b []byte) (m SMBAuth, ok bool) {
	if SMBNTLMType(b) != 3 || len(b) < 52 {
		return m, false
	}
	first := uint64(len(b))
	field := func(at int) ([]byte, bool) {
		n, off := uint64(binary.LittleEndian.Uint16(b[at:])), uint64(binary.LittleEndian.Uint32(b[at+4:]))
		if n == 0 {
			return nil, true
		}
		if off+n > uint64(len(b)) {
			return nil, false
		}
		first = min(first, off)
		return b[off : off+n], true
	}
	_, okL := field(12)
	nt, okN := field(20)
	domain, okD := field(28)
	user, okU := field(36)
	host, okH := field(44)
	if !okL || !okN || !okD || !okU || !okH {
		return m, false
	}
	var flags uint32
	if len(b) >= 64 && first >= 64 {
		flags = binary.LittleEndian.Uint32(b[60:])
	}
	text := func(raw []byte, n int) string {
		raw = raw[:min(len(raw), SMBField)]
		if flags&smbNTLMUnicode != 0 {
			u := make([]uint16, len(raw)/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(raw[2*i:])
			}
			return PlainClip(string(utf16.Decode(u)), n)
		}
		o := make([]byte, len(raw))
		for i, x := range raw {
			if x >= 0x80 {
				x = '?'
			}
			o[i] = x
		}
		return PlainClip(string(o), n)
	}
	m.domain = text(domain, PlainClient)
	m.user = text(user, SMBUser)
	m.host = text(host, PlainClient)
	m.nt = nt
	m.anonymous = m.user == "" || flags&smbNTLMAnonymous != 0 && len(nt) == 0
	return m, true
}

func SMB2Reply(h SMB2Head, status uint32, body []byte) []byte {
	p := make([]byte, 64, 64+len(body))
	copy(p, "\xfeSMB")
	binary.LittleEndian.PutUint16(p[4:], 64)
	binary.LittleEndian.PutUint16(p[6:], h.charge)
	binary.LittleEndian.PutUint32(p[8:], status)
	binary.LittleEndian.PutUint16(p[12:], h.cmd)
	binary.LittleEndian.PutUint16(p[14:], 1)
	binary.LittleEndian.PutUint32(p[16:], 1)
	binary.LittleEndian.PutUint64(p[24:], h.msgID)
	binary.LittleEndian.PutUint32(p[32:], h.pid)
	binary.LittleEndian.PutUint32(p[36:], h.tree)
	binary.LittleEndian.PutUint64(p[40:], h.session)
	return append(p, body...)
}

func SMB2Error(h SMB2Head, status uint32) []byte {
	return SMB2Reply(h, status, []byte{9, 0, 0, 0, 0, 0, 0, 0, 0})
}

func SMB2NegotiateReply(h SMB2Head, dialect uint16, guid [16]byte, now time.Time) []byte {
	sec := SMBNegInit()
	b := make([]byte, 64, 64+len(sec))
	binary.LittleEndian.PutUint16(b, 65)
	binary.LittleEndian.PutUint16(b[2:], 1)
	binary.LittleEndian.PutUint16(b[4:], dialect)
	copy(b[8:], guid[:])
	caps, size := uint32(0x06), uint32(8<<20)
	if dialect == smb2Dialect202 {
		caps, size = 0, 64<<10
	}
	binary.LittleEndian.PutUint32(b[24:], caps)
	binary.LittleEndian.PutUint32(b[28:], size)
	binary.LittleEndian.PutUint32(b[32:], size)
	binary.LittleEndian.PutUint32(b[36:], size)
	binary.LittleEndian.PutUint64(b[40:], SMBFiletime(now))
	binary.LittleEndian.PutUint16(b[56:], 64+64)
	binary.LittleEndian.PutUint16(b[58:], uint16(len(sec)))
	h.cmd = smb2Negotiate
	return SMB2Reply(h, 0, append(b, sec...))
}

func SMB2SessionReply(h SMB2Head, token []byte) []byte {
	b := make([]byte, 8, 8+len(token))
	binary.LittleEndian.PutUint16(b, 9)
	binary.LittleEndian.PutUint16(b[4:], 64+8)
	binary.LittleEndian.PutUint16(b[6:], uint16(len(token)))
	return SMB2Reply(h, smbStatusMoreProcessing, append(b, token...))
}

func SMBFiletime(t time.Time) uint64 {
	return uint64(t.Unix()+11644473600)*10000000 + uint64(t.Nanosecond()/100)
}

func SMBUTF16(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func SMBDER(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b := []byte{tag}
	switch {
	case n < 0x80:
		b = append(b, byte(n))
	case n < 0x100:
		b = append(b, 0x81, byte(n))
	default:
		b = append(b, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func SMBNegInit() []byte {
	hint := SMBDER(0xa3, SMBDER(0x30, SMBDER(0xa0, SMBDER(0x1b, []byte("not_defined_in_RFC4178@please_ignore")))))
	return SMBDER(0x60, smbOIDSPNEGO, SMBDER(0xa0, SMBDER(0x30, SMBDER(0xa0, SMBDER(0x30, smbOIDNTLM)), hint)))
}

func SMBNegResp(token []byte) []byte {
	return SMBDER(0xa1, SMBDER(0x30,
		SMBDER(0xa0, []byte{0x0a, 0x01, 0x01}),
		SMBDER(0xa1, smbOIDNTLM),
		SMBDER(0xa2, SMBDER(0x04, token))))
}

func SMBNTLMChallenge(client uint32, challenge [8]byte, host, domain string, now time.Time) []byte {
	flags := uint32(smbNTLMNTLM | smbNTLMRequestTarget | smbNTLMTargetServer | smbNTLMTargetInfo | smbNTLMVersion)
	flags |= client & (smbNTLMSign | smbNTLMSeal | smbNTLMAlwaysSign | smbNTLMExtSession | smbNTLM128 | smbNTLMKeyExch | smbNTLM56)
	name := []byte(host)
	if client&smbNTLMUnicode != 0 || client&smbNTLMOEM == 0 {
		flags |= smbNTLMUnicode
		name = SMBUTF16(host)
	} else {
		flags |= smbNTLMOEM
	}
	fqdn := strings.ToLower(host)
	if domain != "" {
		fqdn += "." + domain
	}
	var info []byte
	av := func(id uint16, v []byte) {
		info = binary.LittleEndian.AppendUint16(info, id)
		info = binary.LittleEndian.AppendUint16(info, uint16(len(v)))
		info = append(info, v...)
	}
	av(2, SMBUTF16(host))
	av(1, SMBUTF16(host))
	av(4, SMBUTF16(domain))
	av(3, SMBUTF16(fqdn))
	av(7, binary.LittleEndian.AppendUint64(nil, SMBFiletime(now)))
	av(0, nil)
	b := make([]byte, 56, 56+len(name)+len(info))
	copy(b, smbNTLMSig)
	binary.LittleEndian.PutUint32(b[8:], 2)
	binary.LittleEndian.PutUint16(b[12:], uint16(len(name)))
	binary.LittleEndian.PutUint16(b[14:], uint16(len(name)))
	binary.LittleEndian.PutUint32(b[16:], 56)
	binary.LittleEndian.PutUint32(b[20:], flags)
	copy(b[24:], challenge[:])
	binary.LittleEndian.PutUint16(b[40:], uint16(len(info)))
	binary.LittleEndian.PutUint16(b[42:], uint16(len(info)))
	binary.LittleEndian.PutUint32(b[44:], uint32(56+len(name)))
	copy(b[48:], []byte{6, 1, 0, 0, 0, 0, 0, 15})
	return append(append(b, name...), info...)
}

// PlainClip truncates s to n bytes and replaces non-ASCII characters
// with '?'. Used for attacker-controlled strings that end up in replies or
// log fields.
func PlainClip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}
