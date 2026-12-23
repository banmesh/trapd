package main

import (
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
)

func main() {
	cfg, err := config.Load()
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
	for _, svc := range cfg.Services {
		ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", svc.Port))
		if err != nil {
			fmt.Fprintf(os.Stderr, "trapd: listen %s:%d: %v\n", svc.Name, svc.Port, err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "trapd: %s on %d\n", svc.Name, svc.Port)
		go acceptLoop(ln, svc, cfg, lg, &active)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}

func acceptLoop(ln net.Listener, svc config.Service, cfg *config.Config, lg *log.Logger, active *atomic.Int32) {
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
			handle(nc, svc, cfg, lg) // runs first
		}()
	next:
	}
}

func handle(nc net.Conn, svc config.Service, cfg *config.Config, lg *log.Logger) {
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
