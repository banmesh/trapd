package proto

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"trapd/internal/conn"
	traplog "trapd/internal/log"
)

func TestLDAPLogsSimpleBindPassword(t *testing.T) {
	event := runLDAPBind(t, ldapTLV(0x80, []byte("hunter2")))
	if event["auth_type"] != "simple" {
		t.Errorf("auth_type = %v, want simple", event["auth_type"])
	}
	if event["password"] != "hunter2" {
		t.Errorf("password = %v, want hunter2", event["password"])
	}
}

func TestLDAPDoesNotLogSASLCredentialsAsPassword(t *testing.T) {
	mechanism := ldapTLV(0x04, []byte("PLAIN"))
	credentials := ldapTLV(0x04, []byte("secret-sasl-payload"))
	sasl := ldapTLV(0xa3, append(mechanism, credentials...))
	event := runLDAPBind(t, sasl)
	if event["auth_type"] != "sasl" {
		t.Errorf("auth_type = %v, want sasl", event["auth_type"])
	}
	if _, ok := event["password"]; ok {
		t.Errorf("SASL event unexpectedly contains password: %#v", event)
	}
	if bytes.Contains(mustJSON(t, event), []byte("secret-sasl-payload")) {
		t.Errorf("SASL credentials were logged: %#v", event)
	}
}

func TestLDAPConnectionAppliesIdleReadDeadline(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	wrapped := &idleConn{Conn: server, idle: 20 * time.Millisecond}
	_, err := wrapped.Read(make([]byte, 1))
	netErr, ok := err.(net.Error)
	if !ok || !netErr.Timeout() {
		t.Fatalf("Read() error = %v, want timeout", err)
	}
}

func runLDAPBind(t *testing.T, authentication []byte) map[string]any {
	t.Helper()
	logPath := t.TempDir() + "/ldap.jsonl"
	logger, err := traplog.Open(logPath, 0, 0)
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}
	server, client := net.Pipe()
	ldapConn := conn.New(server, "ldap", 389, 2*time.Second, 10, "localhost", logger)
	done := make(chan error, 1)
	go func() { done <- LDAP(ldapConn) }()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	version := ldapTLV(0x02, []byte{3})
	name := ldapTLV(0x04, []byte("cn=admin,dc=example,dc=com"))
	bind := ldapTLV(0x60, append(append(version, name...), authentication...))
	messageID := ldapTLV(0x02, []byte{1})
	request := ldapTLV(0x30, append(messageID, bind...))
	if _, err := client.Write(request); err != nil {
		t.Fatalf("write LDAP bind: %v", err)
	}
	response := make([]byte, 1024)
	n, err := client.Read(response)
	if err != nil {
		t.Fatalf("read LDAP bind response: %v", err)
	}
	if n == 0 || !bytes.Contains(response[:n], []byte{0x0a, 0x01, 0x31}) {
		t.Fatalf("LDAP response %x does not report InvalidCredentials", response[:n])
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("LDAP handler did not return after client disconnect")
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("close event log: %v", err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read event log: %v", err)
	}
	var event map[string]any
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatalf("decode event log %q: %v", data, err)
	}
	return event
}

func ldapTLV(tag byte, content []byte) []byte {
	encoded := []byte{tag}
	if len(content) < 0x80 {
		encoded = append(encoded, byte(len(content)))
	} else {
		encoded = append(encoded, 0x81, byte(len(content)))
	}
	return append(encoded, content...)
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	return data
}
