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

func TestHiddenHostAndReservedSettings(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
name irc.ghost.example.org
listen 0.0.0.0:6667
cloak-key 0123456789abcdef0123
auto-hidden-host yes
reserve-nick Lindb88 Ghost*Bot
reserve-nick Boss
builtin-reserved-nicks no
`), "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HiddenHostSuffix != "users.ghost.example.org" {
		t.Errorf("default suffix = %q", cfg.HiddenHostSuffix)
	}
	if !cfg.AutoHiddenHost || cfg.BuiltinReservedNicks || len(cfg.ReservedNicks) != 3 {
		t.Errorf("settings not applied: %+v", cfg)
	}
	if Defaults().BuiltinReservedNicks != true {
		t.Error("builtin reserved nicks should be on by default")
	}

	for name, text := range map[string]string{
		"short key":    "name irc.t.net\nlisten 0.0.0.0:6667\ncloak-key abc",
		"auto, no key": "name irc.t.net\nlisten 0.0.0.0:6667\nauto-hidden-host yes",
		"bad suffix":   "name irc.t.net\nlisten 0.0.0.0:6667\nhidden-host-suffix *.x",
	} {
		if _, err := Parse(strings.NewReader(text), ""); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestThrottleSettings(t *testing.T) {
	cfg, err := Parse(strings.NewReader("name irc.t.net\nlisten 0.0.0.0:6667\nthrottle-count 0\nthrottle-period 90s\nipv6-prefix 48"), "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ThrottleCount != 0 || cfg.ThrottlePeriod != 90*time.Second || cfg.IPv6Prefix != 48 {
		t.Errorf("settings not applied: %+v", cfg)
	}
	if d := Defaults(); d.ThrottleCount != 4 || d.ThrottlePeriod != 40*time.Second || d.IPv6Prefix != 64 {
		t.Errorf("defaults: %+v", d)
	}
	for _, bad := range []string{"ipv6-prefix 16", "ipv6-prefix 129", "throttle-period 0s", "throttle-count -1"} {
		if _, err := Parse(strings.NewReader("name irc.t.net\nlisten 0.0.0.0:6667\n"+bad), ""); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

const testHash = "$6$rounds=100000$pzSw1qmU2ENh8MW8$GQL0pUw.RzLArWDlg.lfHGNOckBBnSfSEBEaYXZzOKhMNVJVYiF5loenJ5irJp36n36GxTXf/xHxeDqfWFQ02."

func TestOperLines(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	cfg, err := Parse(strings.NewReader("name irc.t.net\nlisten 0.0.0.0:6667\ngline-file glines\n"+
		"oper boss password="+testHash+" hosts=*@198.51.100.7,admin.example.net\n"+
		"oper certy certfp="+strings.ToUpper(fp[:2])+":"+fp[2:]+"\n"), "/var/db/ghostircd")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Opers) != 2 {
		t.Fatalf("%d opers", len(cfg.Opers))
	}
	if o := cfg.Opers[0]; o.Name != "boss" || o.PasswordHash != testHash || len(o.Hosts) != 2 || o.Hosts[1] != "*@admin.example.net" {
		t.Errorf("oper boss = %+v", o)
	}
	if o := cfg.Opers[1]; o.CertFP != fp || o.Hosts[0] != "*@*" || o.PasswordHash != "" {
		t.Errorf("oper certy = %+v", o)
	}
	if cfg.GlineFile != filepath.Join("/var/db/ghostircd", "glines") {
		t.Errorf("gline-file = %q", cfg.GlineFile)
	}

	for name, line := range map[string]string{
		"plain password": "oper x password=secret",
		"nothing":        "oper x hosts=*@*",
		"bad certfp":     "oper x certfp=1234",
		"unknown field":  "oper x password=" + testHash + " level=10",
		"not key=value":  "oper x " + testHash,
		"bad name":       "oper x@y password=" + testHash,
		"twice":          "oper x password=" + testHash + "\noper X password=" + testHash,
	} {
		if _, err := Parse(strings.NewReader("name irc.t.net\nlisten 0.0.0.0:6667\n"+line), ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLinkLines(t *testing.T) {
	fp := strings.Repeat("cd", 32)
	cfg, err := Parse(strings.NewReader("name irc.a.test\nlisten 0.0.0.0:6667\nnumeric 7\n"+
		"listen-server 127.0.0.1:4400\nlisten-server-tls [::]:4401\ntls-cert c.pem\ntls-key k.pem\n"+
		"uworld services.test other.test\n"+
		"link irc.B.test password=secret123 address=198.51.100.2:4400 tls=yes certfp="+fp+" autoconnect=yes\n"+
		"link services.test password=secret456 hosts=127.0.0.1,10.0.0.0/8\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Numeric != 7 || len(cfg.ServerListeners) != 2 || !cfg.ServerListeners[1].TLS || len(cfg.Uworld) != 2 {
		t.Errorf("settings = %+v", cfg)
	}
	if l := cfg.Links[0]; l.Name != "irc.b.test" || !l.TLS || !l.AutoConnect || l.CertFP != fp || l.Address != "198.51.100.2:4400" {
		t.Errorf("link 0 = %+v", l)
	}
	if l := cfg.Links[1]; l.Address != "" || len(l.Hosts) != 2 {
		t.Errorf("link 1 = %+v", l)
	}

	base := "name irc.a.test\nlisten 0.0.0.0:6667\n"
	for name, text := range map[string]string{
		"no numeric":              "link irc.b.test password=secret123",
		"numeric too big":         "numeric 4096",
		"short password":          "numeric 1\nlink irc.b.test password=short",
		"no password":             "numeric 1\nlink irc.b.test address=1.2.3.4:5",
		"autoconnect, no address": "numeric 1\nlink irc.b.test password=secret123 autoconnect=yes",
		"bad host":                "numeric 1\nlink irc.b.test password=secret123 hosts=example.com",
		"not a server name":       "numeric 1\nlink nodots password=secret123",
		"server port, no links":   "listen-server 127.0.0.1:4400",
		"twice":                   "numeric 1\nlink irc.b.test password=secret123\nlink IRC.B.TEST password=secret123",
	} {
		if _, err := Parse(strings.NewReader(base+text), ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Values that are empty, only spaces (also when quoted), or missing their
// fields must give errors, never panics.
func TestMalformedValues(t *testing.T) {
	base := "name irc.t.net\nlisten 0.0.0.0:6667\nnumeric 1\n"
	for _, line := range []string{
		`link "   "`, "link \"\t\"", `link ""`, "link", `oper "   "`, `oper ""`, "oper",
		`name "  "`, `uworld "   "`, `reserve-nick " "`, `listen "  "`, `cloak-key "  "`,
		"link irc.b.test", "link irc.b.test password=", "link irc.b.test =x",
		"link irc.b.test password=secret123 address=", "link irc.b.test password=secret123 address=nohost",
		"oper boss", "oper boss password=", "oper boss hosts=", "oper boss certfp=",
		`oper "boss password="`, "description", "motd \"   \"",
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%q panicked: %v", line, r)
				}
			}()
			if _, err := Parse(strings.NewReader(base+line), ""); err == nil {
				t.Errorf("%q accepted", line)
			}
		}()
	}
	// Valid lines keep working, including quoted values with inner spaces.
	if _, err := Parse(strings.NewReader(base+`description "  A server  "`), ""); err != nil {
		t.Errorf("quoted description: %v", err)
	}
	if _, err := Load("../../ghostircd.conf.example"); err != nil {
		t.Errorf("example config: %v", err)
	}
}

// FuzzParse checks that no config file, however broken, makes the parser
// panic.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"name irc.t.net\nlisten 0.0.0.0:6667\n",
		"link \"   \"\n", "oper \"\"\n", "oper x password=$6$a$b\n",
		"link irc.b.test password=secret123 address=1.2.3.4:5 tls=yes certfp=" + strings.Repeat("ab", 32) + "\n",
		"listen [::1]:6667\nlisten-tls 0.0.0.0:6697\ntls-cert c\ntls-key k\n",
		"numeric 4095\nuworld a.b\nreserve-nick X* y\nping-interval 2m\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		Parse(strings.NewReader(text), "/tmp")
	})
}
