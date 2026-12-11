package server

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/irc"
)

// withAccounts makes c the account server, keeping its accounts in a
// fresh file.
func withAccounts(t *testing.T) func(*config.Config) {
	file := filepath.Join(t.TempDir(), "accounts.json")
	return func(c *config.Config) {
		c.AccountServer = strings.ToLower(c.ServerName)
		c.AccountFile = file
	}
}

func plain(account, password string) string {
	return base64.StdEncoding.EncodeToString([]byte("\x00" + account + "\x00" + password))
}

// expectReply reads until a REGISTER or FAIL line.
func expectRegister(t *testing.T, c *testClient) irc.Message {
	t.Helper()
	return c.expectAny(func(m irc.Message) bool { return m.Command == "REGISTER" || m.Command == "FAIL" })
}

func accountOf(t *testing.T, s *Server, nick string) string {
	t.Helper()
	var a string
	s.locked(func() bool {
		if c := s.userLocked(nick); c != nil {
			a = c.account
		}
		return true
	})
	return a
}

// saslLogin authenticates an unregistered connection with PLAIN.
func saslLogin(t *testing.T, c *testClient, account, password string) irc.Message {
	t.Helper()
	c.send("CAP LS 302", "CAP REQ :sasl", "AUTHENTICATE PLAIN")
	c.expect("CAP")
	if m := c.expect("CAP"); m.Params[1] != "ACK" {
		t.Fatalf("CAP REQ sasl: %+v", m)
	}
	c.expect("AUTHENTICATE")
	c.send("AUTHENTICATE " + plain(account, password))
	return c.expectAny(func(m irc.Message) bool {
		return m.Command == irc.RPL_LOGGEDIN || m.Command == irc.ERR_SASLFAIL
	})
}

func TestRegisterThenSASL(t *testing.T) {
	s := testServer(t, withAccounts(t))
	alice := users(t, s, "Alice")[0]
	alice.send("REGISTER * alice@example.com hunter22pass")
	if m := expectRegister(t, alice); m.Command != "REGISTER" || m.Params[0] != "SUCCESS" || m.Params[1] != "Alice" {
		t.Fatalf("REGISTER = %+v", m)
	}
	if m := alice.expect(irc.RPL_LOGGEDIN); m.Params[2] != "Alice" {
		t.Errorf("900 = %+v", m)
	}
	if a := accountOf(t, s, "Alice"); a != "Alice" {
		t.Errorf("account after REGISTER = %q", a)
	}

	// A new connection logs in with SASL before registering.
	c := dial(t, s.Addrs()[0], false)
	if m := saslLogin(t, c, "alice", "hunter22pass"); m.Command != irc.RPL_LOGGEDIN || m.Params[2] != "Alice" {
		t.Fatalf("SASL = %+v", m)
	}
	c.expect(irc.RPL_SASLSUCCESS)
	c.send("NICK Alice2", "USER a 0 * :A", "CAP END")
	c.expect(irc.RPL_WELCOME)
	c.expectEndOfMOTD()
	c.send("WHOIS Alice2")
	if m := c.expect(irc.RPL_WHOISACCOUNT); m.Params[2] != "Alice" {
		t.Errorf("330 = %+v", m)
	}

	// Wrong password.
	bad := dial(t, s.Addrs()[0], false)
	if m := saslLogin(t, bad, "Alice", "not the password"); m.Command != irc.ERR_SASLFAIL {
		t.Errorf("wrong password: %+v", m)
	}
	// Unknown account: the same answer.
	bad.send("AUTHENTICATE PLAIN")
	bad.expect("AUTHENTICATE")
	bad.send("AUTHENTICATE " + plain("nobodyhere", "whatever123"))
	bad.expect(irc.ERR_SASLFAIL)
}

func TestRegisterRefusals(t *testing.T) {
	s := testServer(t, withAccounts(t))
	a := users(t, s, "Bob")[0]
	cases := []struct{ line, code string }{
		{"REGISTER * * short", "WEAK_PASSWORD"},
		{"REGISTER NickServ * longenough1", "BAD_ACCOUNT_NAME"},
		{"REGISTER bad,name * longenough1", "BAD_ACCOUNT_NAME"},
		{"REGISTER * not-an-email longenough1", "INVALID_EMAIL"},
	}
	for _, tt := range cases {
		a.send(tt.line)
		if m := expectRegister(t, a); m.Command != "FAIL" || m.Params[1] != tt.code {
			t.Errorf("%q: %+v, want FAIL %s", tt.line, m, tt.code)
		}
	}
	a.send("REGISTER * * longenough1")
	if m := expectRegister(t, a); m.Command != "REGISTER" {
		t.Fatalf("REGISTER = %+v", m)
	}
	a.send("REGISTER other * longenough1")
	if m := expectRegister(t, a); m.Params[1] != "ALREADY_AUTHENTICATED" {
		t.Errorf("second REGISTER: %+v", m)
	}
	b := users(t, s, "bob2")[0]
	b.send("REGISTER BOB * longenough1")
	if m := expectRegister(t, b); m.Params[1] != "ACCOUNT_EXISTS" {
		t.Errorf("taken name: %+v", m)
	}
	// regAttemptsPerHour from one host, then no more.
	for i := 0; i < regAttemptsPerHour; i++ {
		b.send("REGISTER * x longenough1")
		expectRegister(t, b)
	}
	b.send("REGISTER fresh * longenough1")
	if m := expectRegister(t, b); m.Params[1] != "TEMPORARILY_UNAVAILABLE" {
		t.Errorf("past the hourly limit: %+v", m)
	}
}

func TestNoAccountsWithoutAccountServer(t *testing.T) {
	s := testServer(t, nil)
	c := dial(t, s.Addrs()[0], false)
	c.send("CAP LS 302")
	if ls := c.expect("CAP"); strings.Contains(ls.Params[2], "sasl") || strings.Contains(ls.Params[2], "account-registration") {
		t.Errorf("LS offers accounts: %q", ls.Params[2])
	}
	c.send("CAP REQ :sasl")
	if m := c.expect("CAP"); m.Params[1] != "NAK" {
		t.Errorf("REQ sasl = %+v", m)
	}
	c.send("REGISTER x * longenough1")
	if m := expectRegister(t, c); m.Params[1] != "TEMPORARILY_UNAVAILABLE" {
		t.Errorf("REGISTER = %+v", m)
	}
}

func TestSASLProtocol(t *testing.T) {
	s := testServer(t, withAccounts(t))
	c := dial(t, s.Addrs()[0], false)
	c.send("CAP LS 302")
	if ls := c.expect("CAP"); !strings.Contains(ls.Params[2], "sasl=PLAIN,EXTERNAL") ||
		!strings.Contains(ls.Params[2], "draft/account-registration=before-connect") {
		t.Errorf("LS = %q", ls.Params[2])
	}
	c.send("CAP REQ :sasl")
	c.expect("CAP")

	c.send("AUTHENTICATE SCRAM-SHA-512")
	if m := c.expect(irc.RPL_SASLMECHS); m.Params[1] != "PLAIN,EXTERNAL" {
		t.Errorf("908 = %+v", m)
	}
	c.expect(irc.ERR_SASLFAIL)
	c.send("AUTHENTICATE EXTERNAL") // no client certificate
	c.expect(irc.ERR_SASLFAIL)

	c.send("AUTHENTICATE PLAIN")
	c.expect("AUTHENTICATE")
	c.send("AUTHENTICATE *")
	c.expect(irc.ERR_SASLABORTED)

	c.send("AUTHENTICATE PLAIN")
	c.expect("AUTHENTICATE")
	c.send("AUTHENTICATE " + strings.Repeat("A", saslChunk+1))
	c.expect(irc.ERR_SASLTOOLONG)

	// Before registration, REGISTER with the nick chosen so far.
	c.send("NICK Longpw", "REGISTER * * "+strings.Repeat("p", 290))
	if m := expectRegister(t, c); m.Command != "REGISTER" {
		t.Fatalf("REGISTER before connecting: %+v", m)
	}
	// A payload of more than one chunk.
	d := dial(t, s.Addrs()[0], false)
	d.send("CAP REQ :sasl", "AUTHENTICATE PLAIN")
	d.expect("CAP")
	d.expect("AUTHENTICATE")
	payload := plain("Longpw", strings.Repeat("p", 290))
	for len(payload) >= saslChunk {
		d.send("AUTHENTICATE " + payload[:saslChunk])
		payload = payload[saslChunk:]
	}
	if payload == "" {
		payload = "+"
	}
	d.send("AUTHENTICATE " + payload)
	if m := d.expect(irc.RPL_LOGGEDIN); m.Params[2] != "Longpw" {
		t.Errorf("chunked PLAIN: %+v", m)
	}
	d.expect(irc.RPL_SASLSUCCESS)
	d.send("AUTHENTICATE PLAIN")
	d.expect(irc.ERR_SASLALREADY)
}

func TestSASLFailuresDisconnect(t *testing.T) {
	s := testServer(t, withAccounts(t))
	c := dial(t, s.Addrs()[0], false)
	c.send("CAP REQ :sasl")
	c.expect("CAP")
	for i := 0; i < saslMaxFails; i++ {
		c.send("AUTHENTICATE PLAIN")
		c.expect("AUTHENTICATE")
		c.send("AUTHENTICATE " + plain("nobody1", "wrong password"))
		c.expect(irc.ERR_SASLFAIL)
	}
	c.expect("ERROR")
}

func TestSASLExternal(t *testing.T) {
	s := testServer(t, withAccounts(t))
	certFile, keyFile := writeCert(t, t.TempDir())
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	dialCert := func() *testClient {
		conn, err := tls.Dial("tcp", s.Addrs()[1].String(), &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return &testClient{t: t, conn: conn, r: bufio.NewReader(conn)}
	}
	// Registering over TLS with a certificate adds it to the account.
	c := dialCert()
	c.register("Certy")
	c.send("REGISTER * * longenough1")
	if m := expectRegister(t, c); m.Command != "REGISTER" {
		t.Fatalf("REGISTER = %+v", m)
	}
	d := dialCert()
	d.send("CAP REQ :sasl", "AUTHENTICATE EXTERNAL")
	d.expect("CAP")
	d.expect("AUTHENTICATE")
	d.send("AUTHENTICATE +")
	if m := d.expect(irc.RPL_LOGGEDIN); m.Params[2] != "Certy" {
		t.Errorf("EXTERNAL: %+v", m)
	}
	// Asking for another account with the certificate: refused.
	e := dialCert()
	e.send("CAP REQ :sasl", "AUTHENTICATE EXTERNAL")
	e.expect("CAP")
	e.expect("AUTHENTICATE")
	e.send("AUTHENTICATE " + base64.StdEncoding.EncodeToString([]byte("someoneelse")))
	e.expect(irc.ERR_SASLFAIL)
}

// accountNetwork: irc.a.test keeps the accounts; irc.b.test links to it
// over TLS (or plaintext) and passes its users' requests on.
func accountNetwork(t *testing.T, useTLS bool) (a, b *Server) {
	t.Helper()
	a = tlsHub(t, func(c *config.Config) {
		withAccounts(t)(c)
		c.Links[0].TLS = useTLS
	})
	addr := a.ServerAddrs()[0].String()
	if useTLS {
		addr = a.ServerAddrs()[1].String()
	}
	b = newTestServer(t, func(c *config.Config) {
		c.ServerName = "irc.b.test"
		c.Numeric = 2
		c.AccountServer = "irc.a.test"
		c.Links = []config.Link{{Name: "irc.a.test", Password: linkPass, Address: addr, TLS: useTLS}}
		if useTLS {
			c.Links[0].CertFP = certFP(t, a)
		}
	}, func(s *Server) { s.floodLag = 0 })
	if err := b.connectLink(&b.cfg.Links[0]); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the link", func() bool { return burstDone(a) && burstDone(b) })
	return a, b
}

func TestAccountsOverTheNetwork(t *testing.T) {
	a, b := accountNetwork(t, true)
	watcher := capUser(t, a, "Watcher", "account-notify")
	joinAll("#acct", watcher)

	// Registered on B, kept on A.
	u := users(t, b, "Remote")[0]
	joinAll("#acct", u)
	watcher.expect("JOIN")
	u.send("REGISTER * * longenough1")
	if m := expectRegister(t, u); m.Command != "REGISTER" || m.Params[1] != "Remote" {
		t.Fatalf("REGISTER via the network: %+v", m)
	}
	if a.accounts.Len() != 1 {
		t.Errorf("A has %d accounts", a.accounts.Len())
	}
	// A sees the login (AC from B, for B's own user).
	if m := watcher.expect("ACCOUNT"); m.Params[0] != "Remote" {
		t.Errorf("ACCOUNT on A = %+v", m)
	}
	waitFor(t, "the account on A", func() bool { return accountOf(t, a, "Remote") == "Remote" })

	// SASL on B, checked by A; the N line carries the account.
	c := dial(t, b.Addrs()[0], false)
	if m := saslLogin(t, c, "remote", "longenough1"); m.Command != irc.RPL_LOGGEDIN {
		t.Fatalf("SASL via the network: %+v", m)
	}
	c.send("NICK Second", "USER s 0 * :S", "CAP END")
	c.expect(irc.RPL_WELCOME)
	waitFor(t, "Second's account on A", func() bool { return accountOf(t, a, "Second") == "Remote" })

	bad := dial(t, b.Addrs()[0], false)
	if m := saslLogin(t, bad, "remote", "wrong password"); m.Command != irc.ERR_SASLFAIL {
		t.Errorf("wrong password via the network: %+v", m)
	}
}

func TestAccountsNeedTLSLink(t *testing.T) {
	_, b := accountNetwork(t, false)
	u := users(t, b, "Plainlink")[0]
	u.send("REGISTER * * longenough1")
	if m := expectRegister(t, u); m.Command != "FAIL" || m.Params[1] != "TEMPORARILY_UNAVAILABLE" {
		t.Errorf("REGISTER over a plaintext link: %+v", m)
	}
}

// A server may set accounts only for its own users, and only the account
// server may answer account requests.
func TestAccountAuthorization(t *testing.T) {
	a := hubServer(t, withAccounts(t))
	local := users(t, a, "Localuser")[0]
	_ = local
	f := linkPeer(t, a) // irc.b.test, not a uworld server, with user joe
	f.send("AC AC " + a.numerics0("Localuser") + " stolen")
	f.sync()
	if acct := accountOf(t, a, "Localuser"); acct != "" {
		t.Errorf("a server set the account of another server's user: %q", acct)
	}
	f.send("AC AC ACAAA joesacct")
	f.sync()
	if acct := accountOf(t, a, "joe"); acct != "joesacct" {
		t.Errorf("a server could not set its own user's account: %q", acct)
	}
}

// Only the account server's XS answers a request.
func TestForgedAccountAnswer(t *testing.T) {
	a := hubServer(t, func(c *config.Config) { c.AccountServer = "irc.c.test" })
	u := users(t, a, "Waiting")[0]
	f := linkPeer(t, a) // irc.b.test
	got := make(chan acctResult, 2)
	a.locked(func() bool {
		c := a.userLocked("Waiting")
		a.acctPending["r1"] = &acctPending{c: c, done: func(r acctResult) { got <- r }, timer: time.NewTimer(time.Hour)}
		return true
	})
	f.send("AC XS " + a.numeric + " r1 OK victim * :yes")
	f.sync()
	select {
	case r := <-got:
		t.Fatalf("an answer from irc.b.test was taken: %+v", r)
	default:
	}
	// The same answer from the account server is.
	a.locked(func() bool { a.cfg.AccountServer = "irc.b.test"; return true })
	f.send("AC XS " + a.numeric + " r1 OK victim * :yes")
	f.sync()
	select {
	case r := <-got:
		if !r.ok || r.account != "victim" {
			t.Errorf("answer = %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the account server's answer was not taken")
	}
	_ = u
}

// expectAny reads until a line, of any command, satisfies ok.
func (c *testClient) expectAny(ok func(irc.Message) bool) irc.Message {
	c.t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var seen []string
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("waiting: %v; got:\n%s", err, strings.Join(seen, ""))
		}
		seen = append(seen, line)
		if m, err := irc.Parse(line); err == nil && ok(m) {
			return m
		}
	}
}

// numerics0 is the P10 numeric of a local user.
func (s *Server) numerics0(nick string) string {
	var n string
	s.locked(func() bool { n = s.userLocked(nick).num; return true })
	return n
}
