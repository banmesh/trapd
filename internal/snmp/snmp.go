package snmp

import (
	"fmt"
	"net"
	"os"

	"trapd/internal/config"
	"trapd/internal/log"

	"github.com/gosnmp/gosnmp"
)

func RunSNMP(cfg *config.Config, lg *log.Logger) {
	port := 161
	for _, s := range cfg.Services {
		if s.Name == "snmp" {
			port = s.Port
			break
		}
	}

	tl := gosnmp.NewTrapListener()
	tl.OnNewTrap = func(p *gosnmp.SnmpPacket, addr *net.UDPAddr) {
		// Extract OIDs from the varbinds (first few, capped)
		oids := make([]string, 0, len(p.Variables))
		for i, v := range p.Variables {
			if i >= 16 {
				break
			}
			oids = append(oids, v.Name)
		}

		lg.Event("snmp", map[string]any{
			"service":  "snmp",
			"src_ip":   addr.IP.String(),
			"src_port": addr.Port,
			"version":  p.Version.String(),
			"oids":     oids,
		})
	}

	addr := fmt.Sprintf("udp://0.0.0.0:%d", port)
	if err := tl.Listen(addr); err != nil {
		fmt.Fprintf(os.Stderr, "trapd: snmp listen %s: %v\n", addr, err)
	}
}
