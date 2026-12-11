// Package config reads the GhostIRCd configuration file.
//
// The file is plain text, one setting per line: a key, then its value.
// Blank lines and lines starting with '#' are ignored. "listen" and
// "listen-tls" may be given more than once. Relative file paths are taken
// from the directory the config file is in.
package config

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lindb88/GhostIRCd/internal/crypt"
)

// Listener is one address the server accepts connections on.
type Listener struct {
	Address string // host:port, the host an IP literal
	TLS     bool
	IPv6    bool
}

// Network is the Go network name for the listener: "tcp4" or "tcp6".
// A tcp6 listener is IPv6-only on every platform, so IPv4 and IPv6 are
// listed separately; this behaves the same on Linux and on the BSDs.
func (l Listener) Network() string {
	if l.IPv6 {
		return "tcp6"
	}
	return "tcp4"
}

// Oper is one operator account.
type Oper struct {
	Name         string
	PasswordHash string   // SHA-512 crypt; empty if only certfp is used
	CertFP       string   // SHA-256 of the TLS client certificate, lower-case hex; optional
	Hosts        []string // user@host masks the oper may connect from
}

// Link is another server this one may link with over P10: another
// GhostIRCd server, or services.
type Link struct {
	Name        string   // its server name, as it gives it in SERVER
	Address     string   // host:port to connect to; empty for links that only come in
	Password    string   // sent and expected in PASS, the same on both ends
	TLS         bool     // TLS both ways: connect with TLS, and accept it only over TLS
	CertFP      string   // SHA-256 of its TLS certificate; pins it (connecting) or requires it (incoming); implies TLS
	AutoConnect bool     // keep connecting to it while it is not linked
	Hosts       []string // addresses it may connect from (IP or CIDR); empty for any
}

// Config is the server configuration.
type Config struct {
	Path string // the file it was loaded from, for REHASH

	ServerName  string
	Network     string
	Description string
	MOTDFile    string

	Listeners []Listener
	TLSCert   string
	TLSKey    string

	MaxPerIP         int           // connections from one host, 0 for no limit
	IPv6Prefix       int           // IPv6 addresses in one prefix count as one host
	ThrottleCount    int           // connection attempts per host allowed in ThrottlePeriod, 0 for no limit
	ThrottlePeriod   time.Duration // quiet time after which the attempts are forgotten
	PingInterval     time.Duration // idle time before the server sends PING
	ResolveHostnames bool
	Ident            bool   // ask clients' ident servers (RFC 1413) for their user name
	Sandbox          bool   // restrict the running server where the OS can (OpenBSD)
	AccountServer    string // name of the server that keeps the network's accounts; "" for none
	AccountFile      string // where the account server keeps them
	NickLen          int
	SendQ            int // bytes queued to a client before it is dropped
	RecvQ            int // bytes of unprocessed input before Excess Flood

	// Hidden hosts (user mode +x).
	CloakKey         string // secret for cloaked hosts; empty disables cloaks
	HiddenHostSuffix string // logged-in users become <account>.<suffix>
	AutoHiddenHost   bool   // give every user +x when they connect

	// Nicks ordinary users may not take.
	BuiltinReservedNicks bool
	ReservedNicks        []string

	Opers     []Oper
	GlineFile string // where G-lines are kept across restarts; empty keeps them in memory only

	// Server links (P10).
	Numeric         int // this server's number on the network, 0-4095; -1 if not set
	Links           []Link
	ServerListeners []Listener // addresses servers connect to
	Uworld          []string   // servers trusted as services (U:lines)
}

// Defaults returns a Config with every optional setting at its default.
func Defaults() *Config {
	return &Config{
		Network:          "GhostNet",
		Description:      "GhostIRCd server",
		MaxPerIP:         5,
		IPv6Prefix:       64,
		ThrottleCount:    4,
		ThrottlePeriod:   40 * time.Second,
		PingInterval:     120 * time.Second,
		ResolveHostnames: true,
		Ident:            true,
		Sandbox:          true,
		NickLen:          15,
		SendQ:            40000,
		RecvQ:            2048,

		BuiltinReservedNicks: true,
		Numeric:              -1,
	}
}

// HasTLS reports whether any listener uses TLS.
func (c *Config) HasTLS() bool {
	for _, l := range append(append([]Listener{}, c.Listeners...), c.ServerListeners...) {
		if l.TLS {
			return true
		}
	}
	return false
}

// Load reads and checks the config file at path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(f, dir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg.Path = path
	return cfg, nil
}

// Parse reads a config from r. Relative paths are resolved against baseDir.
func Parse(r io.Reader, baseDir string) (*Config, error) {
	cfg := Defaults()
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		key, value := line, ""
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			key, value = line[:i], line[i+1:]
		}
		value = unquote(strings.TrimSpace(value))
		// A quoted value of only spaces ("   ") is as empty as no value.
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("line %d: %q needs a value", lineNo, key)
		}
		if err := cfg.set(strings.ToLower(key), value, baseDir); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) set(key, value, baseDir string) error {
	var err error
	switch key {
	case "name":
		c.ServerName = value
	case "network":
		c.Network = value
	case "description":
		c.Description = value
	case "motd":
		c.MOTDFile = resolvePath(value, baseDir)
	case "listen", "listen-tls":
		l, lerr := parseListener(value)
		if lerr != nil {
			return lerr
		}
		l.TLS = key == "listen-tls"
		c.Listeners = append(c.Listeners, l)
	case "tls-cert":
		c.TLSCert = resolvePath(value, baseDir)
	case "tls-key":
		c.TLSKey = resolvePath(value, baseDir)
	case "max-per-ip":
		c.MaxPerIP, err = parseInt(value, 0)
	case "ipv6-prefix":
		c.IPv6Prefix, err = parseInt(value, 32)
		if err == nil && c.IPv6Prefix > 128 {
			err = fmt.Errorf("must be at most 128")
		}
	case "throttle-count":
		c.ThrottleCount, err = parseInt(value, 0)
	case "throttle-period":
		c.ThrottlePeriod, err = time.ParseDuration(value)
		if err == nil && c.ThrottlePeriod < time.Second {
			err = fmt.Errorf("must be at least 1s")
		}
	case "ping-interval":
		c.PingInterval, err = time.ParseDuration(value)
		if err == nil && c.PingInterval < 10*time.Second {
			err = fmt.Errorf("ping-interval must be at least 10s")
		}
	case "resolve-hostnames":
		c.ResolveHostnames, err = parseBool(value)
	case "ident":
		c.Ident, err = parseBool(value)
	case "sandbox":
		c.Sandbox, err = parseBool(value)
	case "account-server":
		c.AccountServer = strings.ToLower(value)
	case "account-file":
		c.AccountFile = resolvePath(value, baseDir)
	case "nicklen":
		c.NickLen, err = parseInt(value, 9)
		if err == nil && c.NickLen > 30 {
			err = fmt.Errorf("nicklen must be at most 30")
		}
	case "sendq":
		c.SendQ, err = parseInt(value, 4096)
	case "recvq":
		c.RecvQ, err = parseInt(value, 512)
	case "cloak-key":
		c.CloakKey = value
		if len(value) < 16 {
			err = fmt.Errorf("must be at least 16 characters; make one with: openssl rand -hex 32")
		}
	case "hidden-host-suffix":
		c.HiddenHostSuffix = strings.Trim(strings.ToLower(value), ".")
	case "auto-hidden-host":
		c.AutoHiddenHost, err = parseBool(value)
	case "builtin-reserved-nicks":
		c.BuiltinReservedNicks, err = parseBool(value)
	case "reserve-nick":
		c.ReservedNicks = append(c.ReservedNicks, strings.Fields(value)...)
	case "oper":
		o, oerr := parseOper(value)
		if oerr != nil {
			return oerr
		}
		for _, other := range c.Opers {
			if strings.EqualFold(other.Name, o.Name) {
				return fmt.Errorf("oper %q is given twice", o.Name)
			}
		}
		c.Opers = append(c.Opers, o)
	case "gline-file":
		c.GlineFile = resolvePath(value, baseDir)
	case "numeric":
		c.Numeric, err = parseInt(value, 0)
		if err == nil && c.Numeric > 4095 {
			err = fmt.Errorf("must be at most 4095")
		}
	case "listen-server", "listen-server-tls":
		l, lerr := parseListener(value)
		if lerr != nil {
			return lerr
		}
		l.TLS = key == "listen-server-tls"
		c.ServerListeners = append(c.ServerListeners, l)
	case "uworld":
		c.Uworld = append(c.Uworld, strings.Fields(strings.ToLower(value))...)
	case "link":
		l, lerr := parseLink(value)
		if lerr != nil {
			return lerr
		}
		for _, other := range c.Links {
			if strings.EqualFold(other.Name, l.Name) {
				return fmt.Errorf("link %q is given twice", l.Name)
			}
		}
		c.Links = append(c.Links, l)
	default:
		return fmt.Errorf("unknown setting %q", key)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	return nil
}

// IsAccountServer says whether this server keeps the network's accounts.
func (c *Config) IsAccountServer() bool {
	return c.AccountServer != "" && strings.EqualFold(c.AccountServer, c.ServerName)
}

// Validate checks that the settings make a usable server.
func (c *Config) Validate() error {
	switch {
	case c.ServerName == "":
		return fmt.Errorf("name is not set")
	case strings.IndexByte(c.ServerName, '.') < 0 || strings.ContainsAny(c.ServerName, " *?!@"):
		return fmt.Errorf("name %q must look like a host name, e.g. irc.example.net", c.ServerName)
	case strings.ContainsAny(c.Network, " "):
		return fmt.Errorf("network %q must not contain spaces", c.Network)
	case len(c.Listeners) == 0:
		return fmt.Errorf("no listen address; add for example \"listen [::]:6667\"")
	case c.HasTLS() && (c.TLSCert == "" || c.TLSKey == ""):
		return fmt.Errorf("listen-tls and listen-server-tls need tls-cert and tls-key")
	case len(c.Links) > 0 && c.Numeric < 0:
		return fmt.Errorf("links need this server's numeric (0-4095, different on every server)")
	case len(c.ServerListeners) > 0 && len(c.Links) == 0:
		return fmt.Errorf("listen-server without any link line: no server could link")
	case c.AutoHiddenHost && c.CloakKey == "":
		return fmt.Errorf("auto-hidden-host needs cloak-key")
	case strings.ContainsAny(c.HiddenHostSuffix, " !@*?"):
		return fmt.Errorf("hidden-host-suffix %q must be a host name", c.HiddenHostSuffix)
	case c.IsAccountServer() && c.AccountFile == "":
		return fmt.Errorf("this server is the account-server: set account-file")
	case c.AccountFile != "" && !c.IsAccountServer():
		return fmt.Errorf("account-file is only for the account-server (%q is not this server)", c.AccountServer)
	case strings.ContainsAny(c.AccountServer, " !@*?"):
		return fmt.Errorf("account-server %q must be a server name", c.AccountServer)
	}
	if c.HiddenHostSuffix == "" {
		c.HiddenHostSuffix = DefaultHiddenSuffix(c.ServerName)
	}
	seen := make(map[string]bool)
	for _, l := range append(append([]Listener{}, c.Listeners...), c.ServerListeners...) {
		if seen[l.Address] {
			return fmt.Errorf("listen address %s is given twice", l.Address)
		}
		seen[l.Address] = true
	}
	return nil
}

// parseLink reads "name password=PW [address=host:port] [tls=yes]
// [certfp=FP] [autoconnect=yes] [hosts=IP,CIDR]".
func parseLink(value string) (Link, error) {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return Link{}, fmt.Errorf("link: missing server name; write: link NAME password=PW [address=host:port] ...")
	}
	tlsOff := false // tls=no given explicitly
	l := Link{Name: strings.ToLower(fields[0])}
	if !strings.Contains(l.Name, ".") || strings.ContainsAny(l.Name, "=@!*?") {
		return l, fmt.Errorf("link: %q is not a server name; write: link NAME password=PW [address=host:port] ...", fields[0])
	}
	for _, f := range fields[1:] {
		k, v, ok := strings.Cut(f, "=")
		if !ok || v == "" {
			return l, fmt.Errorf("link %s: %q should be key=value", l.Name, f)
		}
		var err error
		switch strings.ToLower(k) {
		case "password":
			l.Password = v
		case "address":
			if _, _, err := net.SplitHostPort(v); err != nil {
				return l, fmt.Errorf("link %s: address %q: %v", l.Name, v, err)
			}
			l.Address = v
		case "tls":
			l.TLS, err = parseBool(v)
			tlsOff = err == nil && !l.TLS
		case "autoconnect":
			l.AutoConnect, err = parseBool(v)
		case "certfp":
			fp := strings.ToLower(strings.ReplaceAll(v, ":", ""))
			if len(fp) != 64 || strings.Trim(fp, "0123456789abcdef") != "" {
				return l, fmt.Errorf("link %s: certfp must be a SHA-256 fingerprint (64 hex digits)", l.Name)
			}
			l.CertFP = fp
		case "hosts":
			for _, h := range strings.Split(v, ",") {
				if net.ParseIP(h) == nil {
					if _, _, cerr := net.ParseCIDR(h); cerr != nil {
						return l, fmt.Errorf("link %s: hosts: %q is not an IP address or CIDR range", l.Name, h)
					}
				}
				l.Hosts = append(l.Hosts, h)
			}
		default:
			return l, fmt.Errorf("link %s: unknown field %q", l.Name, k)
		}
		if err != nil {
			return l, fmt.Errorf("link %s: %s: %v", l.Name, k, err)
		}
	}
	// A pinned certificate only exists over TLS: certfp turns TLS on, both
	// for connecting and for accepting the link.
	if l.CertFP != "" {
		if tlsOff {
			return l, fmt.Errorf("link %s: certfp needs TLS; remove tls=no", l.Name)
		}
		l.TLS = true
	}
	switch {
	case len(l.Password) < 8:
		return l, fmt.Errorf("link %s: needs password= of at least 8 characters", l.Name)
	case strings.ContainsAny(l.Password, " :"):
		return l, fmt.Errorf("link %s: the password must not contain spaces or ':'", l.Name)
	case l.AutoConnect && l.Address == "":
		return l, fmt.Errorf("link %s: autoconnect needs address=", l.Name)
	}
	return l, nil
}

// parseOper reads "name password=HASH certfp=FP hosts=MASK,MASK".
func parseOper(value string) (Oper, error) {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return Oper{}, fmt.Errorf("oper: missing name; write: oper NAME password=HASH [certfp=FP] [hosts=user@host,...]")
	}
	o := Oper{Name: fields[0]}
	if strings.ContainsAny(o.Name, "=@!*?") {
		return o, fmt.Errorf("oper: %q is not a name; write: oper NAME password=HASH [certfp=FP] [hosts=user@host,...]", o.Name)
	}
	for _, f := range fields[1:] {
		k, v, ok := strings.Cut(f, "=")
		if !ok || v == "" {
			return o, fmt.Errorf("oper %s: %q should be key=value", o.Name, f)
		}
		switch strings.ToLower(k) {
		case "password":
			if !crypt.Valid(v) {
				return o, fmt.Errorf("oper %s: password must be a SHA-512 crypt hash ($6$...); make one with: ghostircd -mkpasswd", o.Name)
			}
			o.PasswordHash = v
		case "certfp":
			fp := strings.ToLower(strings.ReplaceAll(v, ":", ""))
			if len(fp) != 64 || strings.Trim(fp, "0123456789abcdef") != "" {
				return o, fmt.Errorf("oper %s: certfp must be a SHA-256 fingerprint (64 hex digits)", o.Name)
			}
			o.CertFP = fp
		case "hosts":
			for _, h := range strings.Split(v, ",") {
				if !strings.Contains(h, "@") {
					h = "*@" + h
				}
				o.Hosts = append(o.Hosts, h)
			}
		default:
			return o, fmt.Errorf("oper %s: unknown field %q", o.Name, k)
		}
	}
	if o.PasswordHash == "" && o.CertFP == "" {
		return o, fmt.Errorf("oper %s: needs password=, certfp= or both", o.Name)
	}
	if len(o.Hosts) == 0 {
		o.Hosts = []string{"*@*"}
	}
	return o, nil
}

// DefaultHiddenSuffix makes "users.example.net" from "irc.example.net".
func DefaultHiddenSuffix(serverName string) string {
	labels := strings.Split(strings.ToLower(serverName), ".")
	if len(labels) > 2 {
		labels = labels[1:]
	}
	return "users." + strings.Join(labels, ".")
}

func parseListener(addr string) (Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return Listener{}, fmt.Errorf("listen address %q: %v", addr, err)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return Listener{}, fmt.Errorf("listen address %q: bad port", addr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return Listener{}, fmt.Errorf("listen address %q: host must be an IP address, e.g. 0.0.0.0:6667 or [::]:6667", addr)
	}
	l := Listener{IPv6: ip.To4() == nil}
	l.Address = net.JoinHostPort(ip.String(), port)
	return l, nil
}

func resolvePath(p, baseDir string) string {
	if filepath.IsAbs(p) || baseDir == "" {
		return p
	}
	return filepath.Join(baseDir, p)
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func parseInt(s string, min int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number", s)
	}
	if n < min {
		return 0, fmt.Errorf("must be at least %d", min)
	}
	return n, nil
}

func parseBool(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "yes", "true", "on", "1":
		return true, nil
	case "no", "false", "off", "0":
		return false, nil
	}
	return false, fmt.Errorf("%q is not yes or no", s)
}
