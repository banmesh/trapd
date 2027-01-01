package config

import (
	"reflect"
	"testing"
)

func TestLoadAcceptsConfiguredExtraServices(t *testing.T) {
	t.Setenv("TRAPD_SERVICES", "ldap:389,ldaps:636,snmp:161,smb:445,rsync:873,mssql:1433,socks:1080")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	want := []Service{
		{Name: "ldap", Port: 389},
		{Name: "ldaps", Port: 636},
		{Name: "snmp", Port: 161},
		{Name: "smb", Port: 445},
		{Name: "rsync", Port: 873},
		{Name: "mssql", Port: 1433},
		{Name: "socks", Port: 1080},
	}
	if !reflect.DeepEqual(cfg.Services, want) {
		t.Errorf("services = %#v, want %#v", cfg.Services, want)
	}
}
