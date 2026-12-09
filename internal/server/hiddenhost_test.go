package server

import (
	"io"
	"log"
	"regexp"
	"strings"
	"testing"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/irc"
)

const testKey = "0123456789abcdef0123456789abcdef"

var ip4Cloak = regexp.MustCompile(`^[0-9A-F]{8}\.[0-9A-F]{8}\.[0-9A-F]{8}\.IP$`)

func cloakServer(t *testing.T, key string) *Server {
	t.Helper()
	cfg := config.Defaults()
	cfg.ServerName = "irc.test.net"
	cfg.CloakKey = key
	s, err := New(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCloak(t *testing.T) {
	s := cloakServer(t, testKey)

	a := s.cloak("198.51.100.7", "198.51.100.7")
	b := s.cloak("198.51.100.99", "198.51.100.99")
	c := s.cloak("198.51.7.7", "198.51.7.7")
	if !ip4Cloak.MatchString(a) {
		t.Fatalf("IPv4 cloak %q", a)
	}
	pa, pb, pc := strings.Split(a, "."), strings.Split(b, "."), strings.Split(c, ".")
	if pa[0] == pb[0] || pa[1] != pb[1] || pa[2] != pb[2] {
		t.Errorf("same /24 should share the last parts: %s %s", a, b)
	}
	if pa[1] == pc[1] || pa[2] != pc[2] {
		t.Errorf("same /16 should share only the last part: %s %s", a, c)
	}
	if a != s.cloak("198.51.100.7", "198.51.100.7") {
		t.Error("cloak is not stable")
	}
	if a == cloakServer(t, "another-secret-key-here").cloak("198.51.100.7", "198.51.100.7") {
		t.Error("cloak does not depend on the key")
	}

	six := s.cloak("2001:db8:1:2::7", "2001:db8:1:2::7")
	six2 := s.cloak("2001:db8:1:2::8", "2001:db8:1:2::8")
	if p, p2 := strings.Split(six, ":"), strings.Split(six2, ":"); len(p) != 4 || p[3] != "IP" || p[0] == p2[0] || p[1] != p2[1] {
		t.Errorf("IPv6 cloaks %q %q", six, six2)
	}

	h := s.cloak("host7.dsl.example.com", "198.51.100.7")
	if !regexp.MustCompile(`^GhostNet-[0-9A-F]{8}\.dsl\.example\.com$`).MatchString(h) {
		t.Errorf("host cloak %q", h)
	}
	if h := s.cloak("example.com", "198.51.100.7"); !strings.HasSuffix(h, ".com") || strings.Contains(h, "example") {
		t.Errorf("short host cloak %q", h)
	}
	long := "h7." + strings.Repeat("b", 40) + ".provider-name.example.com"
	if h := s.cloak(long, "198.51.100.7"); !ip4Cloak.MatchString(h) {
		t.Errorf("a cloak too long for a host should fall back to the IP cloak, got %q", h)
	}

	if cloakServer(t, "").cloak("198.51.100.7", "198.51.100.7") != "" {
		t.Error("cloak without a key")
	}
}

func TestHiddenHost(t *testing.T) {
	s := testServer(t, func(c *config.Config) { c.CloakKey = testKey })
	u := users(t, s, "Alice", "Bob")
	alice, bob := u[0], u[1]
	joinAll("#h", alice, bob)
	alice.send("MODE #h +v Alice")
	bob.expect("MODE")

	bob.send("MODE Bob +x")
	if m := bob.expect("MODE"); params(m) != "Bob +x" {
		t.Errorf("MODE = %q", params(m))
	}
	hidden := bob.expect(irc.RPL_HOSTHIDDEN).Params[1]
	if !ip4Cloak.MatchString(hidden) {
		t.Fatalf("hidden host %q", hidden)
	}
	if q := alice.expect("QUIT"); q.Source != "Bob!~bob@127.0.0.1" || q.Params[0] != "Changing host" {
		t.Errorf("QUIT = %+v", q)
	}
	if j := alice.expect("JOIN"); j.Source != "Bob!~bob@"+hidden {
		t.Errorf("JOIN = %+v", j)
	}

	// Alice is opped and voiced: the rejoin brings both back.
	alice.send("MODE Alice +x")
	bob.expect("JOIN")
	if m := bob.expect("MODE"); m.Source != "irc.test.net" || params(m) != "#h +ov Alice Alice" {
		t.Errorf("MODE after rejoin = %+v", m)
	}

	bob.send("MODE Bob -x", "MODE Bob")
	if m := bob.expect(irc.RPL_UMODEIS); m.Params[1] != "+x" {
		t.Errorf("221 = %q (+x cannot be removed)", m.Params[1])
	}

	alice.send("WHOIS Bob")
	if m := alice.expect(irc.RPL_WHOISUSER); m.Params[3] != hidden {
		t.Errorf("WHOIS shows host %q", m.Params[3])
	}
	alice.none(irc.RPL_WHOISACTUALLY)
	bob.send("WHOIS Bob")
	if m := bob.expect(irc.RPL_WHOISACTUALLY); m.Params[2] != "~bob@127.0.0.1" {
		t.Errorf("338 = %q", params(m))
	}

	// Nobody can find a hidden user by real address, except the user.
	alice.send("WHO 127.0.0.1", "WHO *127.0.0.1*")
	alice.expect(irc.RPL_ENDOFWHO)
	alice.expect(irc.RPL_ENDOFWHO)
	alice.none(irc.RPL_WHOREPLY)
	bob.send("WHO 127.0.0.1 %n")
	if m := bob.expect(irc.RPL_WHOSPCRPL); m.Params[1] != "Bob" {
		t.Errorf("354 = %q", params(m))
	}

	// A ban on the real address still holds.
	alice.send("MODE #h +b *!*@127.0.0.1")
	bob.expect("MODE")
	bob.send("PART #h", "JOIN #h")
	bob.expect(irc.ERR_BANNEDFROMCHAN)
}

func TestHiddenHostOff(t *testing.T) {
	s := testServer(t, nil)
	c := users(t, s, "Alice")[0]
	c.send("MODE Alice +x")
	if n := c.expect("NOTICE"); !strings.Contains(n.Params[1], "not enabled") {
		t.Errorf("NOTICE = %q", params(n))
	}
	c.none(irc.RPL_HOSTHIDDEN)
}

func TestAutoHiddenHost(t *testing.T) {
	s := testServer(t, func(c *config.Config) { c.CloakKey = testKey; c.AutoHiddenHost = true })
	c := dial(t, s.Addrs()[0], false)
	c.send("NICK Carol", "USER carol 0 * :Carol")
	w := c.expect(irc.RPL_WELCOME)
	host := w.Params[1][strings.LastIndexByte(w.Params[1], '@')+1:]
	if !ip4Cloak.MatchString(host) {
		t.Errorf("welcome shows %q", w.Params[1])
	}
	if m := c.expect("MODE"); params(m) != "Carol +x" {
		t.Errorf("MODE = %q", params(m))
	}
	c.expect(irc.RPL_HOSTHIDDEN)
}

func TestReservedNicks(t *testing.T) {
	s := testServer(t, func(c *config.Config) { c.ReservedNicks = []string{"Lindb88", "Ghost*Bot"} })
	c := dial(t, s.Addrs()[0], false)
	for _, nick := range []string{"NickServ", "N1ckServ", "Q", "Q_", "X", "ChanServ2", "Admin", "GhostNet", "L1ndb88", "GhostFooBot"} {
		c.send("NICK " + nick)
		if m := c.expect(irc.ERR_ERRONEUSNICKNAME); m.Params[1] != nick || m.Params[2] != "Nickname is reserved" {
			t.Errorf("NICK %s: %q", nick, params(m))
		}
	}
	c.register("Alice")
	c.send("NICK Q")
	c.expect(irc.ERR_ERRONEUSNICKNAME)
}
