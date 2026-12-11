package server

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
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
	"github.com/lindb88/GhostIRCd/internal/irc"
)

// testServer starts a server on 127.0.0.1 (plain and TLS) and, where the
// system has IPv6, on [::1]. Addrs: [plain4, tls4, plain6?]. Flood control
// is off, so tests can send many commands quickly.
func testServer(t *testing.T, edit func(*config.Config)) *Server {
	t.Helper()
	return newTestServer(t, edit, func(s *Server) { s.floodLag = 0 })
}

// newTestServer is testServer with the server's own settings (flood
// control, throttling grace, target limits) left as they are, apart from
// what tweak changes.
func newTestServer(t *testing.T, edit func(*config.Config), tweak func(*Server)) *Server {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.ServerName = "irc.test.net"
	cfg.ResolveHostnames = false
	cfg.Ident = false // ident_test.go turns it on with a fake ident server
	cfg.MaxPerIP = 0
	cfg.TLSCert, cfg.TLSKey = writeCert(t, dir)
	cfg.MOTDFile = filepath.Join(dir, "motd.txt")
	os.WriteFile(cfg.MOTDFile, []byte("Hello\r\nand welcome\n"), 0o644)
	cfg.Listeners = []config.Listener{
		{Address: "127.0.0.1:0"},
		{Address: "127.0.0.1:0", TLS: true},
	}
	if ln, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		ln.Close()
		cfg.Listeners = append(cfg.Listeners, config.Listener{Address: "[::1]:0", IPv6: true})
	}
	if edit != nil {
		edit(cfg)
	}
	s, err := New(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if tweak != nil {
		tweak(s)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Shutdown("test over") })
	return s
}

func writeCert(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "irc.test.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"irc.test.net"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certFile, keyFile
}

type testClient struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func dial(t *testing.T, addr net.Addr, useTLS bool) *testClient {
	t.Helper()
	var conn net.Conn
	var err error
	if useTLS {
		conn, err = tls.Dial("tcp", addr.String(), &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = net.Dial("tcp", addr.String())
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &testClient{t: t, conn: conn, r: bufio.NewReader(conn)}
}

func (c *testClient) send(lines ...string) {
	c.t.Helper()
	for _, l := range lines {
		if _, err := io.WriteString(c.conn, l+"\r\n"); err != nil {
			c.t.Fatal(err)
		}
	}
}

// expect reads lines until one has the given command, and returns it.
func (c *testClient) expect(command string) irc.Message {
	c.t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var seen []string
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("waiting for %s: %v; got:\n%s", command, err, strings.Join(seen, ""))
		}
		seen = append(seen, line)
		m, err := irc.Parse(line)
		if err == nil && m.Command == command {
			return m
		}
	}
}

func (c *testClient) register(nick string) {
	c.t.Helper()
	c.send("NICK "+nick, "USER "+strings.ToLower(nick)+" 0 * :Test User")
	c.expect(irc.RPL_WELCOME)
	c.expectEndOfMOTD()
}

// expectEndOfMOTD waits for 376, or 422 when there is no MOTD.
func (c *testClient) expectEndOfMOTD() {
	c.t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("waiting for the end of the MOTD: %v", err)
		}
		if m, err := irc.Parse(line); err == nil && (m.Command == irc.RPL_ENDOFMOTD || m.Command == irc.ERR_NOMOTD) {
			return
		}
	}
}

func TestRegistration(t *testing.T) {
	s := testServer(t, nil)
	c := dial(t, s.Addrs()[0], false)
	c.send("NICK Alice", "USER alice 0 * :Alice Liddell")

	w := c.expect(irc.RPL_WELCOME)
	if w.Source != "irc.test.net" || w.Params[0] != "Alice" ||
		!strings.HasSuffix(w.Params[1], "Alice!~alice@127.0.0.1") {
		t.Errorf("welcome = %+v", w)
	}
	is := c.expect(irc.RPL_ISUPPORT)
	if !strings.Contains(strings.Join(is.Params, " "), "NICKLEN=15") {
		t.Errorf("ISUPPORT = %v", is.Params)
	}
	if m := c.expect(irc.RPL_MOTD); m.Params[1] != "- Hello" {
		t.Errorf("MOTD line = %q", m.Params[1])
	}

	c.send("PING :token123")
	if p := c.expect("PONG"); p.Params[1] != "token123" {
		t.Errorf("PONG = %+v", p)
	}

	c.send("MODE Alice +iz")
	if m := c.expect("MODE"); m.Params[1] != "+i" {
		t.Errorf("MODE = %+v", m)
	}
	c.expect(irc.ERR_UMODEUNKNOWNFLAG)

	c.send("FROB")
	c.expect(irc.ERR_UNKNOWNCOMMAND)

	c.send("NICK Alice2")
	if m := c.expect("NICK"); m.Source != "Alice!~alice@127.0.0.1" || m.Params[0] != "Alice2" {
		t.Errorf("NICK = %+v", m)
	}

	c.send("QUIT :bye now")
	if e := c.expect("ERROR"); !strings.Contains(e.Params[0], "(Quit: bye now)") {
		t.Errorf("ERROR = %+v", e)
	}
}

func TestNotRegistered(t *testing.T) {
	s := testServer(t, nil)
	c := dial(t, s.Addrs()[0], false)
	c.send("MOTD")
	c.expect(irc.ERR_NOTREGISTERED)
	c.send("NICK 1bad")
	c.expect(irc.ERR_ERRONEUSNICKNAME)
	c.send("USER x")
	c.expect(irc.ERR_NEEDMOREPARAMS)
}

func TestNickInUse(t *testing.T) {
	s := testServer(t, nil)
	a := dial(t, s.Addrs()[0], false)
	a.register("Bob[x]")

	b := dial(t, s.Addrs()[0], false)
	b.send("NICK bob{X}")
	if m := b.expect(irc.ERR_NICKNAMEINUSE); m.Params[0] != "*" {
		t.Errorf("433 target = %q", m.Params[0])
	}
	b.register("Carol")

	// After Bob leaves, his nick is free again.
	a.send("QUIT")
	a.expect("ERROR")
	time.Sleep(100 * time.Millisecond)
	b.send("NICK Bob[x]")
	b.expect("NICK")
}

func TestLongNickIsCut(t *testing.T) {
	s := testServer(t, nil)
	c := dial(t, s.Addrs()[0], false)
	c.send("NICK abcdefghijklmnopqrstuvwxyz", "USER a 0 * :x")
	if w := c.expect(irc.RPL_WELCOME); w.Params[0] != "abcdefghijklmno" {
		t.Errorf("nick = %q", w.Params[0])
	}
}

func TestCapHoldsRegistration(t *testing.T) {
	s := testServer(t, nil)
	c := dial(t, s.Addrs()[0], false)
	c.send("CAP LS 302", "NICK Dave", "USER dave 0 * :Dave")
	if m := c.expect("CAP"); m.Params[1] != "LS" {
		t.Errorf("CAP = %+v", m)
	}
	c.send("CAP REQ :multi-prefix")
	if m := c.expect("CAP"); m.Params[1] != "ACK" || m.Params[2] != "multi-prefix" {
		t.Errorf("CAP = %+v", m)
	}
	c.send("CAP REQ :no-such-cap")
	if m := c.expect("CAP"); m.Params[1] != "NAK" {
		t.Errorf("CAP = %+v", m)
	}
	c.send("PING :before-end")
	c.expect("PONG") // nothing else, in particular no 001, came before this
	c.send("CAP END")
	c.expect(irc.RPL_WELCOME)
}

func TestTLS(t *testing.T) {
	s := testServer(t, nil)
	c := dial(t, s.Addrs()[1], true)
	c.register("Eve")
	if n := c.expect("NOTICE"); !strings.Contains(n.Params[1], "connected with TLS") {
		t.Errorf("notice = %+v", n)
	}
}

func TestIPv6(t *testing.T) {
	s := testServer(t, nil)
	addrs := s.Addrs()
	if len(addrs) < 3 {
		t.Skip("no IPv6 on this system")
	}
	c := dial(t, addrs[2], false)
	c.send("NICK Frank", "USER frank 0 * :Frank")
	if w := c.expect(irc.RPL_WELCOME); !strings.HasSuffix(w.Params[1], "@0::1") {
		t.Errorf("welcome = %q (an IPv6 host must not start with ':')", w.Params[1])
	}
}

func TestMaxPerIP(t *testing.T) {
	s := testServer(t, func(c *config.Config) { c.MaxPerIP = 2 })
	a := dial(t, s.Addrs()[0], false)
	a.register("One")
	b := dial(t, s.Addrs()[0], false)
	b.register("Two")
	c := dial(t, s.Addrs()[0], false)
	if e := c.expect("ERROR"); !strings.Contains(e.Params[0], "Too many connections") {
		t.Errorf("ERROR = %+v", e)
	}
}

func TestExcessFlood(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.RecvQ = 512 }, nil)
	c := dial(t, s.Addrs()[0], false)
	c.register("Flooder")
	go func() {
		for i := 0; i < 200; i++ {
			if _, err := io.WriteString(c.conn, "PING :aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n"); err != nil {
				return
			}
		}
	}()
	if e := c.expect("ERROR"); !strings.Contains(e.Params[0], "Excess Flood") {
		t.Errorf("ERROR = %+v", e)
	}
}

func TestInputTooLong(t *testing.T) {
	s := testServer(t, nil)
	c := dial(t, s.Addrs()[0], false)
	c.register("Long")
	c.send("PING :" + strings.Repeat("x", 600))
	c.expect(irc.ERR_INPUTTOOLONG)
	c.send("PING :" + strings.Repeat("x", 10000))
	c.expect(irc.ERR_INPUTTOOLONG)
	c.send("PING :still-here")
	c.expect("PONG")
}

func TestPingTimeout(t *testing.T) {
	s := testServer(t, func(c *config.Config) { c.PingInterval = 400 * time.Millisecond })
	c := dial(t, s.Addrs()[0], false)
	c.register("Sleepy")
	if p := c.expect("PING"); p.Params[0] != "irc.test.net" {
		t.Errorf("PING = %+v", p)
	}
	if e := c.expect("ERROR"); !strings.Contains(e.Params[0], "Ping timeout") {
		t.Errorf("ERROR = %+v", e)
	}
}

func TestShutdown(t *testing.T) {
	s := testServer(t, nil)
	c := dial(t, s.Addrs()[0], false)
	c.register("Last")
	go s.Shutdown("Going down")
	if e := c.expect("ERROR"); !strings.Contains(e.Params[0], "Going down") {
		t.Errorf("ERROR = %+v", e)
	}
	if conn, err := net.DialTimeout("tcp", s.Addrs()[0].String(), time.Second); err == nil {
		conn.Close()
		t.Error("server still accepts connections after Shutdown")
	}
}

// expectWhere reads lines until one has the command and satisfies ok.
func (c *testClient) expectWhere(command string, ok func(irc.Message) bool) irc.Message {
	c.t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var seen []string
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("waiting for %s: %v; got:\n%s", command, err, strings.Join(seen, ""))
		}
		seen = append(seen, line)
		m, err := irc.Parse(line)
		if err == nil && m.Command == command && ok(m) {
			return m
		}
	}
}

// none checks that no line with the command arrives before the server
// answers a PING sent now.
func (c *testClient) none(command string) {
	c.t.Helper()
	c.send("PING :sync")
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("waiting for PONG: %v", err)
		}
		m, _ := irc.Parse(line)
		if m.Command == command {
			c.t.Fatalf("unexpected %s", strings.TrimSpace(line))
		}
		if m.Command == "PONG" && len(m.Params) > 1 && m.Params[1] == "sync" {
			return
		}
	}
}
