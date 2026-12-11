package server

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/irc"
)

// capUser registers nick after enabling caps with CAP 302.
func capUser(t *testing.T, s *Server, nick string, caps ...string) *testClient {
	t.Helper()
	c := dial(t, s.Addrs()[0], false)
	c.send("CAP LS 302", "CAP REQ :"+strings.Join(caps, " "))
	c.expect("CAP")
	if m := c.expect("CAP"); m.Params[1] != "ACK" {
		t.Fatalf("CAP REQ %v: %+v", caps, m)
	}
	c.send("NICK "+nick, "USER "+strings.ToLower(nick)+" 0 * :"+nick+"'s real name", "CAP END")
	c.expect(irc.RPL_WELCOME)
	c.expectEndOfMOTD()
	return c
}

func TestCapNegotiation(t *testing.T) {
	s := testServer(t, nil)
	c := dial(t, s.Addrs()[0], false)
	c.send("CAP LS 302")
	ls := c.expect("CAP")
	for _, want := range []string{"multi-prefix", "server-time", "away-notify", "account-notify", "extended-join", "chghost", "echo-message", "invite-notify", "userhost-in-names", "cap-notify"} {
		if !strings.Contains(" "+ls.Params[2]+" ", " "+want+" ") {
			t.Errorf("LS lacks %s: %q", want, ls.Params[2])
		}
	}
	// One unknown capability refuses the whole request.
	c.send("CAP REQ :multi-prefix bogus")
	if m := c.expect("CAP"); m.Params[1] != "NAK" || m.Params[2] != "multi-prefix bogus" {
		t.Errorf("NAK = %+v", m)
	}
	c.send("CAP LIST")
	if m := c.expect("CAP"); m.Params[2] != "cap-notify" { // 302 implies cap-notify; nothing else
		t.Errorf("LIST = %q", m.Params[2])
	}
	c.send("CAP REQ :multi-prefix away-notify", "CAP REQ :-away-notify", "CAP LIST")
	c.expect("CAP")
	c.expect("CAP")
	if m := c.expect("CAP"); m.Params[2] != "cap-notify multi-prefix" {
		t.Errorf("LIST = %q", m.Params[2])
	}
	c.send("CAP FROB")
	c.expect(irc.ERR_INVALIDCAPCMD)
}

var timeTag = regexp.MustCompile(`^@time=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z `)

func TestServerTime(t *testing.T) {
	s := testServer(t, nil)
	c := capUser(t, s, "Timed", "server-time")
	c.send("PING :x")
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, _ := c.r.ReadString('\n')
	if !timeTag.MatchString(line) {
		t.Errorf("no time tag: %q", line)
	}
	if m, _ := irc.Parse(line); m.Command != "PONG" {
		t.Errorf("tagged line parses as %+v", m)
	}
	plain := users(t, s, "Plain")[0]
	plain.send("PING :x")
	plain.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, _ := plain.r.ReadString('\n'); strings.HasPrefix(line, "@") {
		t.Errorf("tag without server-time: %q", line)
	}
}

func TestMultiPrefixAndUserhostInNames(t *testing.T) {
	s := testServer(t, nil)
	alice := users(t, s, "Alice")[0]
	joinAll("#p", alice)
	alice.send("MODE #p +v Alice")
	alice.expect("MODE")
	multi := capUser(t, s, "Multi", "multi-prefix", "userhost-in-names")
	plain := users(t, s, "Plain")[0]
	joinAll("#p", multi, plain)

	multi.send("NAMES #p")
	n := multi.expect(irc.RPL_NAMREPLY)
	if !strings.Contains(" "+n.Params[3]+" ", " @+Alice!~alice@127.0.0.1 ") {
		t.Errorf("NAMES with multi-prefix and userhost-in-names = %q", n.Params[3])
	}
	plain.send("NAMES #p")
	if n := plain.expect(irc.RPL_NAMREPLY); !strings.Contains(" "+n.Params[3]+" ", " @Alice ") {
		t.Errorf("plain NAMES = %q", n.Params[3])
	}
	multi.send("WHO #p")
	w := multi.expectWhere(irc.RPL_WHOREPLY, func(m irc.Message) bool { return m.Params[5] == "Alice" })
	if w.Params[6] != "H@+" {
		t.Errorf("WHO flags with multi-prefix = %q", w.Params[6])
	}
}

func TestExtendedJoinAndAwayNotify(t *testing.T) {
	s := testServer(t, nil)
	ext := capUser(t, s, "Ext", "extended-join", "away-notify")
	plain := users(t, s, "Plain")[0]
	joinAll("#e", ext, plain)

	bob := users(t, s, "Bob")[0]
	bob.send("AWAY :at lunch", "JOIN #e")
	isBob := func(m irc.Message) bool { return m.Source == "Bob!~bob@127.0.0.1" }
	j := ext.expectWhere("JOIN", isBob)
	if j.Source != "Bob!~bob@127.0.0.1" || len(j.Params) != 3 || j.Params[1] != "*" || j.Params[2] != "Test User" {
		t.Errorf("extended JOIN = %+v", j)
	}
	// An away user joining: away-notify tells at once.
	if a := ext.expect("AWAY"); a.Source != "Bob!~bob@127.0.0.1" || a.Params[0] != "at lunch" {
		t.Errorf("AWAY after JOIN = %+v", a)
	}
	if j := plain.expectWhere("JOIN", isBob); len(j.Params) != 1 {
		t.Errorf("plain JOIN = %+v", j)
	}

	bob.send("AWAY")
	if a := ext.expect("AWAY"); len(a.Params) != 0 {
		t.Errorf("back = %+v", a)
	}
	bob.send("AWAY :again")
	if a := ext.expect("AWAY"); a.Params[0] != "again" {
		t.Errorf("away = %+v", a)
	}
	plain.none("AWAY")
}

func TestChghost(t *testing.T) {
	s := testServer(t, func(c *config.Config) { c.CloakKey = testKey })
	chg := capUser(t, s, "Chg", "chghost")
	plain := users(t, s, "Plain")[0]
	bob := capUser(t, s, "Bob", "chghost")
	joinAll("#h", chg, plain, bob)

	bob.send("MODE Bob +x")
	if m := chg.expect("CHGHOST"); m.Source != "Bob!~bob@127.0.0.1" || m.Params[0] != "~bob" || !ip4Cloak.MatchString(m.Params[1]) {
		t.Errorf("CHGHOST = %+v", m)
	}
	chg.none("QUIT")
	if m := bob.expect("CHGHOST"); !ip4Cloak.MatchString(m.Params[1]) {
		t.Errorf("CHGHOST to Bob = %+v", m)
	}
	// Without chghost: the quit and rejoin, as before.
	if q := plain.expect("QUIT"); q.Params[0] != "Changing host" {
		t.Errorf("QUIT = %+v", q)
	}
	plain.expect("JOIN")
}

func TestInviteNotifyAndEchoMessage(t *testing.T) {
	s := testServer(t, nil)
	op1 := users(t, s, "OpOne")[0]
	joinAll("#i", op1)
	op2 := capUser(t, s, "OpTwo", "invite-notify", "echo-message")
	joinAll("#i", op2)
	op1.send("MODE #i +o OpTwo")
	op2.expect("MODE")
	carol := users(t, s, "Carol")[0]

	op1.send("INVITE Carol #i")
	carol.expect("INVITE")
	if m := op2.expect("INVITE"); m.Source != "OpOne!~opone@127.0.0.1" || params(m) != "Carol #i" {
		t.Errorf("invite-notify = %+v", m)
	}

	op2.send("PRIVMSG #i :hello", "NOTICE Carol :psst")
	if m := op2.expect("PRIVMSG"); m.Source != "OpTwo!~optwo@127.0.0.1" || params(m) != "#i hello" {
		t.Errorf("echo to channel = %+v", m)
	}
	if m := op2.expect("NOTICE"); params(m) != "Carol psst" {
		t.Errorf("echo of private NOTICE = %+v", m)
	}
	op1.expect("PRIVMSG") // OpTwo's message, delivered normally
	op1.send("PRIVMSG #i :no echo for me")
	op2.expect("PRIVMSG")
	op1.none("PRIVMSG")
}

func TestCapsWithRemoteUsers(t *testing.T) {
	a := hubServer(t, nil)
	c := capUser(t, a, "Watcher", "extended-join", "away-notify", "account-notify")
	joinAll("#net", c)
	f := linkServices(t, a)

	f.send("]]AAA J #net " + itoa(int(time.Now().Unix())))
	if j := c.expect("JOIN"); j.Source != "Q!TheQBot@CServe.test" || len(j.Params) != 3 || j.Params[2] != "The Q Bot" {
		t.Errorf("remote extended JOIN = %+v", j)
	}
	f.send("]]AAA A :brb")
	if m := c.expect("AWAY"); m.Source != "Q!TheQBot@CServe.test" || m.Params[0] != "brb" {
		t.Errorf("remote AWAY = %+v", m)
	}
	f.send("]] AC ]]AAA qaccount")
	if m := c.expect("ACCOUNT"); m.Params[0] != "qaccount" {
		t.Errorf("ACCOUNT = %+v", m)
	}
	// Logging in the watcher itself: it hears about it too.
	f.send("]] AC " + f.nums["Watcher"] + " watcher")
	if m := c.expect("ACCOUNT"); m.Source != "Watcher!~watcher@127.0.0.1" || m.Params[0] != "watcher" {
		t.Errorf("own ACCOUNT = %+v", m)
	}
	f.send("]] AC ]]AAA U")
	if m := c.expect("ACCOUNT"); m.Params[0] != "*" {
		t.Errorf("logout = %+v", m)
	}
}
