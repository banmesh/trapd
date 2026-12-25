package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"trapd/internal/config"
	"trapd/internal/conn"
	"trapd/internal/log"
	"trapd/internal/proto"
	"trapd/internal/snmp"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "trapd: %v\n", err)
		os.Exit(1)
	}
	tlsConfig, err := loadTLSConfig(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "trapd: %v\n", err)
		os.Exit(1)
	}
	if dir := filepath.Dir(cfg.LogPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "trapd: mkdir log dir: %v\n", err)
			os.Exit(1)
		}
	}
	lg, err := log.Open(cfg.LogPath, cfg.LogMaxBytes, cfg.LogMaxFiles)
	if err != nil {
		fmt.Fprintf(os.Stderr, "trapd: open log: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		if err := lg.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "trapd: close log: %v\n", err)
		}
	}()

	var active atomic.Int32
	// Start SNMP trap listener if configured. SNMP is UDP and connectionless,
	// so it runs as a separate goroutine sharing the same logger, not through
	// the conn.Conn/Handler pipeline.
	if hasService(cfg, "snmp") {
		go snmp.RunSNMP(cfg, lg)
	}
	for _, svc := range cfg.Services {
		if svc.Name == "snmp" {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", svc.Port))
		if err != nil {
			fmt.Fprintf(os.Stderr, "trapd: listen %s:%d: %v\n", svc.Name, svc.Port, err)
			os.Exit(1)
		}

		fmt.Fprintf(os.Stderr, "trapd: %s on %d\n", svc.Name, svc.Port)
		go acceptLoop(ln, svc, cfg, lg, &active, tlsConfig)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}

func hasService(cfg *config.Config, name string) bool {
	for _, s := range cfg.Services {
		if s.Name == name {
			return true
		}
	}
	return false
}

func acceptLoop(ln net.Listener, svc config.Service, cfg *config.Config, lg *log.Logger, active *atomic.Int32, tlsConfig *tls.Config) {
	for {
		nc, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		// Atomic admission: compare-and-swap so the cap is exact.
		for {
			cur := active.Load()
			if int(cur) >= cfg.MaxConn {
				// Close errors here only mean the peer already gone; nothing to report.
				_ = nc.Close()
				goto next
			}
			if active.CompareAndSwap(cur, cur+1) {
				break
			}
		}
		go func() {
			defer active.Add(-1)
			defer func() { _ = nc.Close() }() // runs third (last)
			defer func() {
				if r := recover(); r != nil { // runs second
					fmt.Fprintf(os.Stderr, "trapd: panic in %s: %v\n", svc.Name, r)
				}
			}()
			handle(nc, svc, cfg, lg, tlsConfig) // runs first
		}()
	next:
	}
}

func handle(nc net.Conn, svc config.Service, cfg *config.Config, lg *log.Logger, tlsConfig *tls.Config) {
	if svc.Name == "ldaps" {
		secureConn, err := prepareTLSConn(nc, tlsConfig)
		if err != nil {
			return
		}
		nc = secureConn
	}
	c := conn.New(nc, svc.Name, svc.Port, time.Duration(cfg.IdleSecs*float64(time.Second)), cfg.MaxCmds, cfg.Hostname, lg)
	c.Ev("connect", nil)
	h, ok := proto.Registry[svc.Name]
	if !ok {
		return
	}
	err := h(c)
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
		return
	}
	// Anything else is a protocol bug — surface it, but never let it kill the process.
	fmt.Fprintf(os.Stderr, "trapd: handler %s: %v\n", svc.Name, err)
}

func loadTLSConfig(cfg *config.Config) (*tls.Config, error) {
	if !hasService(cfg, "ldaps") {
		return nil, nil
	}
	if cfg.TLSCert == "" || cfg.TLSKey == "" {
		return nil, fmt.Errorf("ldaps requires TRAPD_TLS_CERT and TRAPD_TLS_KEY")
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("load ldaps certificate: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

func prepareTLSConn(nc net.Conn, tlsConfig *tls.Config) (net.Conn, error) {
	if tlsConfig == nil {
		return nil, fmt.Errorf("ldaps TLS configuration is missing")
	}
	tlsConn := tls.Server(nc, tlsConfig)
	if err := tlsConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	return tlsConn, nil
}
