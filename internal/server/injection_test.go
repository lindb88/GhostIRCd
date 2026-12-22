package server

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/irc"
)

// saslRaw sends one PLAIN or EXTERNAL payload and returns the answer.
func saslRaw(t *testing.T, c *testClient, mech, payload string) irc.Message {
	t.Helper()
	c.send("AUTHENTICATE " + mech)
	c.expect("AUTHENTICATE")
	c.send("AUTHENTICATE " + base64.StdEncoding.EncodeToString([]byte(payload)))
	return c.expectAny(func(m irc.Message) bool { return m.Command == irc.RPL_LOGGEDIN || m.Command == irc.ERR_SASLFAIL })
}

// SASL data is base64, so it can hold line ends and spaces. None of it may
// reach the account server as lines or parameters of its own.
func TestSASLCannotInjectServerLines(t *testing.T) {
	a, b := accountNetwork(t, true)
	users(t, b, "Mallory")
	users(t, a, "Victim")
	waitFor(t, "Mallory on A", func() bool { return a.locked(func() bool { return a.userLocked("Mallory") != nil }) })
	var num, bs string
	b.locked(func() bool { num, bs = b.userLocked("Mallory").num, b.numeric; return true })
	evil := "\r\n" + bs + " AC " + num + " Admin\r\n" + bs + " GL * +*@203.0.113.9 3600 1 1 :x\r\n" + bs + " D Victim :x (x)\r\n" + bs + " Z"

	c := dial(t, b.Addrs()[0], false) // never registers
	c.send("CAP LS 302", "CAP REQ :sasl")
	for _, payload := range []string{
		"\x00x" + evil + "\x00password1",    // in the name
		"\x00x\x00password1" + evil,         // in the password
		"\x00x * * :password1\x00password1", // extra parameters
		"\x00x" + strings.ReplaceAll(evil, "\r\n", "\n") + "\x00password1",
	} {
		if m := saslRaw(t, c, "PLAIN", payload); m.Command != irc.ERR_SASLFAIL {
			t.Errorf("%q: %+v", payload, m)
		}
	}
	// Anything that did get through would have come before this answer.
	u := users(t, b, "Later")[0]
	u.send("REGISTER * * longenough1")
	if m := expectRegister(t, u); m.Command != "REGISTER" {
		t.Fatalf("REGISTER = %+v", m)
	}
	if acct := accountOf(t, a, "Mallory"); acct != "" {
		t.Errorf("Mallory is logged in as %q on A", acct)
	}
	if n := glineCount(a); n != 0 {
		t.Errorf("%d G-lines on A", n)
	}
	if !a.locked(func() bool { return a.userLocked("Victim") != nil }) {
		t.Error("Victim was killed")
	}
}

// The last guard: a line with a line end in it is never sent to a server.
func TestLinkSendRefusesLineEnds(t *testing.T) {
	hub := hubServer(t, nil)
	f := linkPeer(t, hub)
	hub.locked(func() bool {
		for l := range hub.links {
			for _, bad := range []string{"AB WA :a\nAB WA :b", "AB WA :a\rb", "AB WA :a\x00b"} {
				l.send(bad)
			}
			l.send("AB WA :good")
		}
		return true
	})
	if pl := f.expect("WA"); pl.Params[0] != "good" {
		t.Errorf("the peer got %q", pl.Params)
	}
}

func TestBareCRIsRemoved(t *testing.T) {
	hub := hubServer(t, nil)
	f := linkPeer(t, hub)
	us := users(t, hub, "Mal", "Bob")
	joinAll("#c", us...)
	us[0].send("PRIVMSG Bob :hi\rQUIT :gotcha")
	if m := us[1].expect("PRIVMSG"); m.Params[1] != "hiQUIT :gotcha" {
		t.Errorf("Bob got %q", m.Params[1])
	}
	us[0].send("AWAY :x\rAB GL * +*@203.0.113.9 3600 :inj\x00")
	if pl := f.expect("A"); strings.ContainsAny(pl.Params[0], "\r\x00") {
		t.Errorf("the other server got %q", pl.Params)
	}
}

// A broad G-line from services is kept in the file, and must not stop the
// next start; nor may a very long one wrap around to the past.
func TestNetworkGlineSurvivesRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "glines")
	hub := hubServer(t, func(c *config.Config) { c.GlineFile = file })
	f := linkServices(t, hub)
	f.send("]] GL * +*@* 3600 1 1 :lockdown")
	f.send("]] GL * +*@198.51.100.7 9999999999999 1 1 :forever")
	waitFor(t, "the G-lines", func() bool { return glineCount(hub) == 2 })
	cfg := *hub.cfg
	again, err := New(&cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := glineCount(again); n != 2 {
		t.Errorf("%d G-lines after a restart, want 2", n)
	}
}

func TestOnlyOpInvitesGetPastBans(t *testing.T) {
	s := testServer(t, nil)
	us := users(t, s, "Op", "Member", "Banned")
	joinAll("#c", us[0], us[1])
	us[0].send("MODE #c +bk Banned!*@* sekrit")
	us[1].expect("MODE")
	us[1].send("INVITE Banned #c")
	us[2].expect("INVITE") // the message itself still arrives
	us[2].send("JOIN #c sekrit")
	us[2].expect(irc.ERR_BANNEDFROMCHAN)
	us[0].send("INVITE Banned #c")
	us[2].expect("INVITE")
	us[2].send("JOIN #c")
	us[2].expect("JOIN")
}

// One host that guesses wrong is stopped before the account itself is, so
// it cannot lock the owner out.
func TestWrongPasswordsDoNotLockTheOwnerOut(t *testing.T) {
	s := testServer(t, withAccounts(t))
	alice := users(t, s, "Alice")[0]
	alice.send("REGISTER * * hunter22pass")
	expectRegister(t, alice)
	fails := func() int {
		n := 0
		s.locked(func() bool {
			for _, f := range s.loginFails {
				n = len(f)
			}
			return true
		})
		return n
	}
	c := dial(t, s.Addrs()[0], false)
	if m := saslLogin(t, c, "Alice", "hunter22pass"); m.Command != irc.RPL_LOGGEDIN {
		t.Fatalf("right password: %+v", m)
	}
	if n := fails(); n != 0 {
		t.Errorf("a good login left %d failures", n)
	}
	for i := 0; i < 3; i++ {
		c := dial(t, s.Addrs()[0], false)
		c.send("CAP LS 302", "CAP REQ :sasl")
		for j := 0; j < saslMaxFails; j++ {
			saslRaw(t, c, "PLAIN", "\x00Alice\x00wrong password")
		}
	}
	if n := fails(); n != loginFailsPerHost {
		t.Errorf("%d failures counted, want %d", n, loginFailsPerHost)
	}
	// This host is refused now, right password or not; the account is not.
	c = dial(t, s.Addrs()[0], false)
	if m := saslLogin(t, c, "Alice", "hunter22pass"); m.Command != irc.ERR_SASLFAIL {
		t.Errorf("a host past its limit: %+v", m)
	}
	if name, err := s.accounts.Login("Alice", "hunter22pass"); err != nil || name != "Alice" {
		t.Errorf("the owner, from elsewhere: %q, %v", name, err)
	}
}

func TestAttemptsAreForgotten(t *testing.T) {
	s := testServer(t, nil)
	now := time.Now()
	s.locked(func() bool {
		s.regAttempts["old"] = []time.Time{now.Add(-2 * time.Hour)}
		s.regAttempts["new"] = []time.Time{now.Add(-2 * time.Hour), now}
		s.loginFails["old"] = []time.Time{now.Add(-time.Hour)}
		s.expireAttemptsLocked(now)
		if len(s.regAttempts) != 1 || len(s.regAttempts["new"]) != 1 || len(s.loginFails) != 0 {
			t.Errorf("left: %v %v", s.regAttempts, s.loginFails)
		}
		return true
	})
}

// A request too long for one P10 line is refused, never cut: a cut
// password would lock its owner out of the new account.
func TestLongRegisterOverTheNetwork(t *testing.T) {
	a, b := accountNetwork(t, true)
	u := users(t, b, "Remote")[0]
	email := strings.Repeat("e", 200) + "@example.com"
	u.send("REGISTER * " + email + " " + strings.Repeat("p", 270))
	if m := expectRegister(t, u); m.Command != "FAIL" || m.Params[1] != "UNACCEPTABLE_PASSWORD" {
		t.Errorf("REGISTER = %+v", m)
	}
	if n := a.accounts.Len(); n != 0 {
		t.Errorf("%d accounts were made", n)
	}
	u.send("REGISTER * * " + strings.Repeat("p", 300))
	if m := expectRegister(t, u); m.Command != "REGISTER" {
		t.Fatalf("a 300-character password: %+v", m)
	}
	if _, err := a.accounts.Login("Remote", strings.Repeat("p", 300)); err != nil {
		t.Errorf("logging in with it: %v", err)
	}
}
