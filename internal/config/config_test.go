package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseExample(t *testing.T) {
	cfg, err := Load("../../ghostircd.conf.example")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerName != "irc.example.net" || cfg.Network != "GhostNet" {
		t.Errorf("names: %q %q", cfg.ServerName, cfg.Network)
	}
	if len(cfg.Listeners) != 4 {
		t.Fatalf("got %d listeners, want 4", len(cfg.Listeners))
	}
	want := []Listener{
		{"0.0.0.0:6667", false, false},
		{"[::]:6667", false, true},
		{"0.0.0.0:6697", true, false},
		{"[::]:6697", true, true},
	}
	for i, l := range cfg.Listeners {
		if l != want[i] {
			t.Errorf("listener %d = %+v, want %+v", i, l, want[i])
		}
	}
	if !filepath.IsAbs(cfg.TLSCert) {
		t.Errorf("tls-cert %q was not made absolute", cfg.TLSCert)
	}
}

func TestParseSettings(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
# comment
name	irc.test.net
description   "A test server"
listen 127.0.0.1:7000
listen ::1:7000x
`), "/etc/ghostircd")
	if err == nil {
		t.Fatalf("bad address accepted: %+v", cfg)
	}

	cfg, err = Parse(strings.NewReader(`
name	irc.test.net
description   "A test server"
listen [::1]:7000
motd motd.txt
max-per-ip 0
ping-interval 3m
resolve-hostnames no
nicklen 20
`), "/etc/ghostircd")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Description != "A test server" || cfg.MaxPerIP != 0 || cfg.PingInterval != 3*time.Minute ||
		cfg.ResolveHostnames || cfg.NickLen != 20 || cfg.MOTDFile != filepath.Join("/etc/ghostircd", "motd.txt") {
		t.Errorf("settings not applied: %+v", cfg)
	}
	if l := cfg.Listeners[0]; !l.IPv6 || l.Network() != "tcp6" || l.Address != "[::1]:7000" {
		t.Errorf("listener = %+v", l)
	}
}

func TestParseErrors(t *testing.T) {
	tests := map[string]string{
		"no name":         "listen 0.0.0.0:6667",
		"bad name":        "name ghost\nlisten 0.0.0.0:6667",
		"no listener":     "name irc.test.net",
		"tls without key": "name irc.test.net\nlisten-tls 0.0.0.0:6697",
		"unknown key":     "name irc.test.net\nlisten 0.0.0.0:6667\nfrobnicate yes",
		"host name":       "name irc.test.net\nlisten localhost:6667",
		"no host":         "name irc.test.net\nlisten :6667",
		"duplicate":       "name irc.test.net\nlisten 0.0.0.0:6667\nlisten 0.0.0.0:6667",
		"bad bool":        "name irc.test.net\nlisten 0.0.0.0:6667\nresolve-hostnames maybe",
		"short ping":      "name irc.test.net\nlisten 0.0.0.0:6667\nping-interval 1s",
		"missing value":   "name irc.test.net\nlisten",
	}
	for name, text := range tests {
		if _, err := Parse(strings.NewReader(text), ""); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
