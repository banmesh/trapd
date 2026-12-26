package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

type Service struct {
	Name string
	Port int
}

type Config struct {
	Services    []Service
	LogPath     string
	TLSCert     string
	TLSKey      string
	LogMaxBytes int64 // rotate when the active file exceeds this
	LogMaxFiles int   // keep N rotated files (trapd.log.1 .. .N)
	MaxConn     int
	IdleSecs    float64
	MaxCmds     int
	Hostname    string
}

// ValidNames is the set of protocols the binary was built with.
var ValidNames = map[string]bool{
	"ftp": true, "pop3": true, "imap": true, "redis": true,
	"postgres": true, "mysql": true, "vnc": true, "rdp": true, "memcached": true,
	"raw": true, "smb": true, "ldap": true, "ldaps": true,
	"rsync": true, "mssql": true, "snmp": true,
	"socks": true,
}

func Load() (*Config, error) {
	c := &Config{
		LogPath:  env("TRAPD_LOG", "/var/log/trapd/trapd.log"),
		TLSCert:  env("TRAPD_TLS_CERT", ""),
		TLSKey:   env("TRAPD_TLS_KEY", ""),
		Hostname: env("TRAPD_HOSTNAME", "mail.example.com"),
	}
	var err error
	if c.MaxConn, err = envInt("TRAPD_MAX_CONN", 200); err != nil {
		return nil, err
	}
	if c.MaxCmds, err = envInt("TRAPD_MAX_CMDS", 20); err != nil {
		return nil, err
	}
	if c.IdleSecs, err = envFloat("TRAPD_IDLE", 30); err != nil {
		return nil, err
	}
	raw := env("TRAPD_SERVICES", "ftp:2121,pop3:1110,imap:1143,redis:6379")
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, portStr, ok := strings.Cut(item, ":")
		port, err := strconv.Atoi(portStr)
		if !ok || err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("bad TRAPD_SERVICES entry %q (use name:PORT)", item)
		}
		if !ValidNames[name] {
			return nil, fmt.Errorf("unknown service %q in TRAPD_SERVICES", name)
		}
		c.Services = append(c.Services, Service{Name: name, Port: port})
	}
	if len(c.Services) == 0 {
		return nil, fmt.Errorf("TRAPD_SERVICES is empty")
	}
	if c.LogMaxBytes, err = envInt64("TRAPD_LOG_MAX_BYTES", 10*1024*1024); err != nil {
		return nil, fmt.Errorf("TRAPD_LOG_MAX_BYTES: %w", err)
	}
	if c.LogMaxFiles, err = envInt("TRAPD_LOG_MAX_FILES", 5); err != nil {
		return nil, fmt.Errorf("TRAPD_LOG_MAX_FILES: %w", err)
	}
	return c, nil
}

func envInt64(k string, def int64) (int64, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	return strconv.ParseInt(v, 10, 64)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
func envInt(k string, def int) (int, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	return strconv.Atoi(v)
}
func envFloat(k string, def float64) (float64, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	return strconv.ParseFloat(v, 64)
}
