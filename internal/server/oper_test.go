package server

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/crypt"
	"github.com/lindb88/GhostIRCd/internal/irc"
)

var operHash = func() string {
	h, err := crypt.Hash("s3cret")
	if err != nil {
		panic(err)
	}
	return h
}()

func withOpers(extra ...config.Oper) func(*config.Config) {
	return func(c *config.Config) {
		c.Opers = append([]config.Oper{
			{Name: "boss", PasswordHash: operHash, Hosts: []string{"*@127.0.0.1"}},
			{Name: "remote", PasswordHash: operHash, Hosts: []string{"*@10.9.8.7"}},
		}, extra...)
	}
}

func (c *testClient) oper() {
	c.t.Helper()
	c.send("OPER boss s3cret")
	c.expect(irc.RPL_YOUREOPER)
	c.expect("MODE")
}

func TestOper(t *testing.T) {
	s := testServer(t, withOpers())
	u := users(t, s, "Bob", "Carol", "Mallory")
	bob, carol, mallory := u[0], u[1], u[2]

	bob.send("OPER boss s3cret")
	bob.expect(irc.RPL_YOUREOPER)
	if m := bob.expect("MODE"); params(m) != "Bob +os" {
		t.Errorf("MODE = %q", params(m))
	}

	// Failures: each tells the opers; the third disconnects.
	mallory.send("OPER boss wrong")
	mallory.expect(irc.ERR_PASSWDMISMATCH)
	if n := bob.expect("NOTICE"); !strings.Contains(n.Params[1], "Failed OPER attempt by Mallory") || !strings.Contains(n.Params[1], "wrong password") {
		t.Errorf("snotice = %q", n.Params[1])
	}
	mallory.send("OPER nobody s3cret")
	mallory.expect(irc.ERR_NOOPERHOST)
	mallory.send("OPER remote s3cret") // right password, wrong host
	mallory.expect(irc.ERR_NOOPERHOST)
	if e := mallory.expect("ERROR"); !strings.Contains(e.Params[0], "Too many failed OPER attempts") {
		t.Errorf("ERROR = %q", e.Params[0])
	}

	carol.send("WHOIS Bob")
	carol.expect(irc.RPL_WHOISOPERATOR)
	carol.send("LUSERS")
	if m := carol.expect(irc.RPL_LUSEROP); m.Params[1] != "1" {
		t.Errorf("252 = %q", params(m))
	}
	carol.send("USERHOST Bob")
	if m := carol.expect(irc.RPL_USERHOST); !strings.HasPrefix(m.Params[1], "Bob*=") {
		t.Errorf("302 = %q", m.Params[1])
	}
	carol.send("WHO Bob")
	if m := carol.expect(irc.RPL_WHOREPLY); m.Params[6] != "H*" {
		t.Errorf("352 flags = %q", m.Params[6])
	}
	carol.send("WHO * o")
	carol.expectWhere(irc.RPL_WHOREPLY, func(m irc.Message) bool { return m.Params[5] == "Bob" })
	carol.none(irc.RPL_WHOREPLY) // only opers

	// Operators see real addresses.
	bob.send("WHOIS Carol")
	if m := bob.expect(irc.RPL_WHOISACTUALLY); m.Params[2] != "~carol@127.0.0.1" {
		t.Errorf("338 = %q", params(m))
	}

	// Non-operators get 481.
	for _, cmd := range []string{"KILL Bob :x", "WALLOPS :x", "REHASH", "GLINE"} {
		carol.send(cmd)
		carol.expect(irc.ERR_NOPRIVILEGES)
	}
	carol.send("MODE Carol +o")
	carol.none("MODE")

	bob.send("MODE Bob -o")
	if m := bob.expect("MODE"); params(m) != "Bob -os" {
		t.Errorf("MODE = %q", params(m))
	}
	carol.send("LUSERS")
	carol.none(irc.RPL_LUSEROP)
}

func TestKillAndWallops(t *testing.T) {
	s := testServer(t, withOpers())
	u := users(t, s, "Bob", "Carol", "Dave", "Eve")
	bob, carol, dave, eve := u[0], u[1], u[2], u[3]
	bob.oper()
	joinAll("#k", dave, carol)

	bob.send("KILL Carol :spamming")
	if k := carol.expect("KILL"); k.Source != "Bob!~bob@127.0.0.1" || params(k) != "Carol spamming" {
		t.Errorf("KILL = %+v", k)
	}
	if e := carol.expect("ERROR"); !strings.Contains(e.Params[0], "Killed (Bob (spamming))") {
		t.Errorf("ERROR = %q", e.Params[0])
	}
	if q := dave.expect("QUIT"); q.Params[0] != "Killed (Bob (spamming))" {
		t.Errorf("QUIT = %q", q.Params[0])
	}
	if n := bob.expect("NOTICE"); !strings.Contains(n.Params[1], "Received KILL message for Carol") {
		t.Errorf("snotice = %q", n.Params[1])
	}
	bob.send("KILL Nobody :x")
	bob.expect(irc.ERR_NOSUCHNICK)

	dave.send("MODE Dave +w")
	dave.expect("MODE")
	bob.send("WALLOPS :network maintenance at 22:00")
	if w := dave.expect("WALLOPS"); w.Source != "Bob!~bob@127.0.0.1" || w.Params[0] != "network maintenance at 22:00" {
		t.Errorf("WALLOPS = %+v", w)
	}
	eve.none("WALLOPS")
}

func TestOperIsExemptFromTargetLimits(t *testing.T) {
	s := newTestServer(t, withOpers(), func(s *Server) { s.floodLag = 0 })
	u := users(t, s, "Maker", "Bob")
	maker, bob := u[0], u[1]
	var chans []string
	for i := 0; i < startTargets+3; i++ {
		chans = append(chans, fmt.Sprintf("#o%d", i))
	}
	joinAll(strings.Join(chans, ","), maker)
	for range chans[1:] {
		maker.expect(irc.RPL_ENDOFNAMES)
	}
	bob.oper()
	bob.send("JOIN " + strings.Join(chans, ","))
	for range chans {
		bob.expect(irc.RPL_ENDOFNAMES)
	}
	bob.none(irc.ERR_TARGETTOOFAST)
}

func TestOperCertFP(t *testing.T) {
	cert, fp := clientCert(t)
	s := testServer(t, withOpers(config.Oper{Name: "certonly", CertFP: fp, Hosts: []string{"*@*"}}))

	conn, err := tls.Dial("tcp", s.Addrs()[1].String(), &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := &testClient{t: t, conn: conn, r: bufio.NewReader(conn)}
	c.register("Certy")
	c.send("OPER certonly")
	c.expect(irc.RPL_YOUREOPER)

	plain := users(t, s, "Plain")[0]
	plain.send("OPER certonly")
	plain.expect(irc.ERR_NOOPERHOST)
}

func clientCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "oper"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(sum[:])
}

func TestGline(t *testing.T) {
	s := testServer(t, withOpers())
	u := users(t, s, "Bob", "Victim")
	bob, victim := u[0], u[1]
	bob.oper()

	for _, bad := range []string{"GLINE +*@* 1h :x", "GLINE +*@10.0.0.0/8 1h :x", "GLINE +*@*.* 1h :x", "GLINE +*@1.2.3.4 forever :x", "GLINE +*@1.2.3.4 400d :x"} {
		bob.send(bad)
		if n := bob.expect("NOTICE"); !strings.Contains(n.Params[1], "Bad G-line") && !strings.Contains(n.Params[1], "duration") {
			t.Errorf("%s: %q", bad, n.Params[1])
		}
	}

	bob.send("GLINE +*@127.0.0.0/24 1h :go away")
	if n := bob.expect("NOTICE"); !strings.Contains(n.Params[1], "adding G-line for *@127.0.0.0/24") {
		t.Errorf("snotice = %q", n.Params[1])
	}
	if e := victim.expect("ERROR"); !strings.Contains(e.Params[0], "G-lined (go away)") {
		t.Errorf("ERROR = %q", e.Params[0])
	}
	bob.send("PING :still-here") // operators are not removed
	bob.expect("PONG")

	again := dial(t, s.Addrs()[0], false)
	again.send("NICK Again", "USER again 0 * :x")
	if e := again.expect("ERROR"); !strings.Contains(e.Params[0], "G-lined") {
		t.Errorf("ERROR at registration = %q", e.Params[0])
	}

	bob.send("GLINE")
	if g := bob.expect(irc.RPL_GLIST); g.Params[1] != "*@127.0.0.0/24" || g.Params[4] != "+" {
		t.Errorf("280 = %q", params(g))
	}
	bob.expect(irc.RPL_ENDOFGLIST)

	bob.send("GLINE -*@127.0.0.0/24", "GLINE -*@127.0.0.0/24")
	bob.expectWhere("NOTICE", func(m irc.Message) bool { return strings.Contains(m.Params[1], "removing G-line") })
	bob.expect(irc.ERR_NOSUCHGLINE)
	users(t, s, "Welcome")
}

func TestGlineFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "glines")
	edit := func(c *config.Config) {
		withOpers()(c)
		c.GlineFile = file
	}
	s := testServer(t, edit)
	bob := users(t, s, "Bob")[0]
	bob.oper()
	bob.send("GLINE +baduser@203.0.113.9 2h :abuse", "GLINE +*@*.spam.example 1d :spam source")
	bob.expect("NOTICE")
	bob.expectWhere("NOTICE", func(m irc.Message) bool { return strings.Contains(m.Params[1], "spam.example") })

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "baduser@203.0.113.9 ") || !strings.Contains(string(data), " Bob :spam source") {
		t.Errorf("file:\n%s", data)
	}
	// An expired line in the file is dropped when it is read.
	os.WriteFile(file, append(data, []byte("*@198.51.100.1 1000 900 Old :expired\n")...), 0o600)

	cfg := config.Defaults()
	cfg.ServerName = "irc.test.net"
	cfg.GlineFile = file
	s2, err := New(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.glines) != 2 || s2.glines[0].mask != "baduser@203.0.113.9" || s2.glines[1].reason != "spam source" {
		t.Errorf("loaded %d G-lines: %+v", len(s2.glines), s2.glines)
	}
}

func TestRehash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ghostircd.conf")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	base := "name irc.test.net\nlisten " + addr + "\nresolve-hostnames no\nmax-per-ip 0\n"
	os.WriteFile(path, []byte(base), 0o600)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	s.floodLag = 0
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Shutdown("test over") })

	c := users(t, s, "Bob")[0]
	c.send("OPER boss s3cret")
	c.expect(irc.ERR_NOOPERHOST)

	os.WriteFile(path, []byte(base+"oper boss password="+operHash+" hosts=*@127.0.0.1\nreserve-nick Bobby\n"), 0o600)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	c.oper()
	c.send("NICK Bobby")
	c.expect(irc.ERR_ERRONEUSNICKNAME)

	// A broken file changes nothing.
	os.WriteFile(path, []byte(base+"frobnicate yes\n"), 0o600)
	c.send("REHASH")
	c.expect(irc.RPL_REHASHING)
	if n := c.expect("NOTICE"); !strings.Contains(n.Params[1], "Rehash failed") {
		t.Errorf("notice = %q", n.Params[1])
	}
	c.send("NICK Bobby")
	c.expect(irc.ERR_ERRONEUSNICKNAME)
}

func TestParseGlineMask(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3.4":           "*@1.2.3.4",
		"~bad@1.2.3.4":      "~bad@1.2.3.4",
		"*@10.1.0.0/16":     "*@10.1.0.0/16",
		"*@10.1.2.3/16":     "*@10.1.0.0/16",
		"*@2001:DB8::/32":   "*@2001:db8::/32",
		"*@*.Bad.Example":   "*@*.bad.example",
		"@host.example.com": "*@host.example.com",
	} {
		g, err := parseGlineMask(in)
		if err != nil || g.mask != want {
			t.Errorf("parseGlineMask(%q) = %v, %v; want %s", in, g, err, want)
		}
	}
	for _, bad := range []string{"*@*", "*", "*@*.*", "*@1.0.0.0/8", "*@2001::/16", "a b@c", "*@1.2.3.4/x"} {
		if _, err := parseGlineMask(bad); err == nil {
			t.Errorf("parseGlineMask(%q) accepted", bad)
		}
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"3600": time.Hour, "90s": 90 * time.Second, "30m": 30 * time.Minute,
		"12h": 12 * time.Hour, "7d": 7 * 24 * time.Hour, "2w": 14 * 24 * time.Hour,
	} {
		if got, err := parseDuration(in); err != nil || got != want {
			t.Errorf("parseDuration(%q) = %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "0", "-5", "x", "366d", "1y"} {
		if _, err := parseDuration(bad); err == nil {
			t.Errorf("parseDuration(%q) accepted", bad)
		}
	}
}

func TestGlineExpiry(t *testing.T) {
	s := &Server{cfg: config.Defaults(), log: log.New(io.Discard, "", 0), clients: map[*Client]struct{}{}}
	g, _ := parseGlineMask("*@1.2.3.4")
	g.expires = time.Now().Add(-time.Second)
	g2, _ := parseGlineMask("*@1.2.3.5")
	g2.expires = time.Now().Add(time.Hour)
	s.glines = []*gline{g, g2}
	s.expireGlinesLocked(time.Now())
	if len(s.glines) != 1 || s.glines[0] != g2 {
		t.Errorf("after expiry: %+v", s.glines)
	}
}
