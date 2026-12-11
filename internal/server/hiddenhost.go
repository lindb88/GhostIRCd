package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

// Hidden hosts (user mode +x).
//
// A user with an account (once there are services) is shown as
// <account>.<hidden-host-suffix>, as on QuakeNet. Until then, and for users
// who are not logged in, the host is replaced by a cloak: keyed hashes
// that cannot be turned back into the address without the cloak key, but
// that stay the same for the same address, so bans keep working:
//
//	198.51.100.7            -> 3F2A9C01.77B0E4D2.C1D9A6B3.IP
//	2001:db8:1:2::7         -> 9E1F0A2B:4C7D8E9F:A0B1C2D3:IP
//	host7.dsl.example.com   -> GhostNet-5A1B2C3D.dsl.example.com
//
// The parts of an IP cloak cover the whole address, then a /24 and a /16
// (IPv4) or a /64 and a /48 (IPv6), so "*.C1D9A6B3.IP" bans a /16.
// A host name keeps all but its first label, so a ban can still name the
// provider.

// cloak returns the cloaked form of a client's host, or "" if cloaks are
// off (no cloak-key).
func (s *Server) cloak(realHost, ip string) string {
	key := s.cfg.CloakKey
	if key == "" {
		return ""
	}
	h := func(parts ...string) string {
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(strings.Join(parts, "\x00")))
		return strings.ToUpper(hex.EncodeToString(mac.Sum(nil))[:8])
	}

	if realHost != displayIP(ip) {
		labels := strings.Split(realHost, ".")
		rest := labels[len(labels)-1:]
		if len(labels) >= 3 {
			rest = labels[1:]
		}
		c := cloakPrefix(s.cfg.Network) + "-" + h("host", realHost) + "." + strings.Join(rest, ".")
		if len(c) <= hostLen {
			return c
		}
		// Too long to show: fall back to the IP cloak.
	}

	addr := net.ParseIP(ip)
	if v4 := addr.To4(); v4 != nil {
		a := v4.String()
		p24 := net.IP(v4.Mask(net.CIDRMask(24, 32))).String()
		p16 := net.IP(v4.Mask(net.CIDRMask(16, 32))).String()
		return h("ip4", a) + "." + h("ip4/24", p24) + "." + h("ip4/16", p16) + ".IP"
	}
	if addr == nil {
		return h("other", ip) + ".IP"
	}
	p64 := addr.Mask(net.CIDRMask(64, 128)).String()
	p48 := addr.Mask(net.CIDRMask(48, 128)).String()
	return h("ip6", addr.String()) + ":" + h("ip6/64", p64) + ":" + h("ip6/48", p48) + ":IP"
}

// cloakPrefix is the network name with anything a host may not hold removed.
func cloakPrefix(network string) string {
	p := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return -1
	}, network)
	if p == "" {
		return "user"
	}
	return p
}

// hiddenHostLocked is the host c would get with +x, or "" if none can be
// given.
func (s *Server) hiddenHostLocked(c *Client) string {
	if c.account != "" {
		return strings.ToLower(c.account) + "." + s.cfg.HiddenHostSuffix
	}
	return s.cloak(c.realHost, c.ip)
}

// hideHostLocked gives c its hidden host. To everyone in a channel with c
// it looks, as in ircu, as if c quit and came back with the new host,
// keeping its ops and voice. It returns false if no hidden host is
// available.
func (s *Server) hideHostLocked(c *Client) bool {
	host := s.hiddenHostLocked(c)
	if host == "" {
		return false
	}
	c.hidden = true
	if host == c.host {
		return true
	}
	if !c.registered || len(c.channels) == 0 {
		c.host = host
		return true
	}

	// Clients with chghost get one CHGHOST line; the others see the
	// quit and rejoin.
	chg := irc.Message{Source: c.prefix(), Command: "CHGHOST", Params: []string{c.user, host}}.String()
	quit := irc.Message{Source: c.prefix(), Command: "QUIT", Params: []string{"Changing host"}}.String()
	for p := range s.peersLocked(c) {
		if p.has("chghost") {
			p.sendLine(chg)
		} else {
			p.sendLine(quit)
		}
	}
	if c.server == nil && c.has("chghost") {
		c.sendLine(chg)
	}
	c.host = host
	for ch := range c.channels {
		var changes []modeChange
		if m := ch.members[c]; m.op {
			changes = append(changes, modeChange{true, 'o', c.nick})
		}
		if m := ch.members[c]; m.voice {
			changes = append(changes, modeChange{true, 'v', c.nick})
		}
		var mode string
		if len(changes) > 0 {
			params := append([]string{ch.name}, formatModes(changes)...)
			mode = irc.Message{Source: s.cfg.ServerName, Command: "MODE", Params: params}.String()
		}
		for m := range ch.members {
			if m == c || m.has("chghost") {
				continue
			}
			m.sendLine(joinLine(m, c, ch))
			if mode != "" {
				m.sendLine(mode)
			}
		}
	}
	return true
}
