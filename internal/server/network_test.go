package server

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/irc"
	"github.com/lindb88/GhostIRCd/internal/p10"
)

const linkPass = "link-secret-123"

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (s *Server) locked(f func() bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return f()
}

// burstDone reports whether s has a link whose burst it has received.
func burstDone(s *Server) bool {
	return s.locked(func() bool {
		for l := range s.links {
			if l.gotBurst {
				return true
			}
		}
		return false
	})
}

// hubServer is irc.a.test (numeric 1), listening for servers.
func hubServer(t *testing.T, edit func(*config.Config)) *Server {
	return testServer(t, func(c *config.Config) {
		c.ServerName = "irc.a.test"
		c.Description = "Server A"
		c.Numeric = 1
		c.ServerListeners = []config.Listener{{Address: "127.0.0.1:0"}}
		c.Links = []config.Link{
			{Name: "irc.b.test", Password: linkPass},
			{Name: "services.test", Password: linkPass},
		}
		c.Uworld = []string{"services.test"}
		if edit != nil {
			edit(c)
		}
	})
}

// leafServer is irc.b.test (numeric 2), which connects to hub.
func leafServer(t *testing.T, hub *Server, start bool) *Server {
	return newTestServer(t, func(c *config.Config) {
		c.ServerName = "irc.b.test"
		c.Description = "Server B"
		c.Numeric = 2
		c.Links = []config.Link{{Name: "irc.a.test", Password: linkPass,
			Address: hub.ServerAddrs()[0].String(), AutoConnect: start}}
	}, func(s *Server) {
		s.floodLag = 0
		s.connectInterval = 100 * time.Millisecond
	})
}

func TestLinkBurstAndTS(t *testing.T) {
	a := hubServer(t, nil)
	alice := users(t, a, "Alice")[0]
	joinAll("#net", alice)
	alice.send("TOPIC #net :hello from A", "MODE #net +k key")
	alice.expect("TOPIC")
	alice.expect("MODE")
	time.Sleep(1100 * time.Millisecond) // B's channel must be newer

	// B is started without linking yet, so Bob makes his own #net first.
	b := leafServer(t, a, false)
	bob := users(t, b, "Bob")[0]
	bob.send("JOIN #net")
	bob.expect(irc.RPL_ENDOFNAMES)

	if err := b.connectLink(&b.cfg.Links[0]); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the burst", func() bool { return burstDone(a) && burstDone(b) })

	// A's channel is older: Bob loses his ops, and gets A's topic and key.
	if m := bob.expect("MODE"); m.Source != "irc.b.test" || !strings.HasPrefix(m.Params[1], "-") || !strings.Contains(params(m), "Bob") {
		t.Errorf("MODE undoing B's channel = %+v", m)
	}
	bob.expectWhere("JOIN", func(m irc.Message) bool { return m.Source == "Alice!~alice@127.0.0.1" })
	alice.expectWhere("JOIN", func(m irc.Message) bool { return m.Source == "Bob!~bob@127.0.0.1" })

	bob.send("NAMES #net", "MODE #net", "TOPIC #net")
	if n := bob.expect(irc.RPL_NAMREPLY); !strings.Contains(n.Params[3], "@Alice") || strings.Contains(n.Params[3], "@Bob") {
		t.Errorf("NAMES on B = %q", n.Params[3])
	}
	if m := bob.expect(irc.RPL_CHANNELMODEIS); !strings.Contains(params(m), "key") {
		t.Errorf("324 on B = %q", params(m))
	}
	if m := bob.expect(irc.RPL_TOPIC); m.Params[2] != "hello from A" {
		t.Errorf("332 on B = %q", params(m))
	}

	// Messages, nick changes, modes and kicks cross the link.
	alice.send("PRIVMSG #net :hi B")
	if m := bob.expect("PRIVMSG"); m.Source != "Alice!~alice@127.0.0.1" || params(m) != "#net hi B" {
		t.Errorf("PRIVMSG on B = %+v", m)
	}
	bob.send("PRIVMSG Alice :hi A")
	if m := alice.expect("PRIVMSG"); m.Source != "Bob!~bob@127.0.0.1" || params(m) != "Alice hi A" {
		t.Errorf("private PRIVMSG on A = %+v", m)
	}
	alice.send("MODE #net +v Bob")
	if m := bob.expect("MODE"); m.Source != "Alice!~alice@127.0.0.1" || params(m) != "#net +v Bob" {
		t.Errorf("MODE on B = %+v", m)
	}
	alice.send("NICK Alicia")
	if m := bob.expect("NICK"); m.Source != "Alice!~alice@127.0.0.1" || m.Params[0] != "Alicia" {
		t.Errorf("NICK on B = %+v", m)
	}
	bob.send("AWAY :lunch")
	bob.expect(irc.RPL_NOWAWAY)
	waitFor(t, "away on A", func() bool {
		return a.locked(func() bool { c := a.clientLocked("Bob"); return c != nil && c.away == "lunch" })
	})

	alice.send("WHOIS Bob")
	if m := alice.expect(irc.RPL_WHOISSERVER); m.Params[2] != "irc.b.test" || m.Params[3] != "Server B" {
		t.Errorf("312 = %q", params(m))
	}
	alice.send("LUSERS")
	if m := alice.expect(irc.RPL_LUSERCLIENT); !strings.Contains(m.Params[1], "on 2 servers") {
		t.Errorf("251 = %q", m.Params[1])
	}
	alice.send("LINKS")
	alice.expectWhere(irc.RPL_LINKS, func(m irc.Message) bool { return m.Params[1] == "irc.b.test" && m.Params[2] == "irc.a.test" })

	alice.send("KICK #net Bob :bye")
	if m := bob.expect("KICK"); params(m) != "#net Bob bye" {
		t.Errorf("KICK on B = %q", params(m))
	}
	waitFor(t, "kick on B", func() bool {
		return b.locked(func() bool { ch := b.channelLocked("#net"); return ch != nil && len(ch.members) == 1 })
	})

	// A netsplit: everyone on B quits for A's users, with both names.
	bob.send("JOIN #net key") // the key came from A in the burst
	bob.expect(irc.RPL_ENDOFNAMES)
	alice.expect("JOIN")
	alice.send("SQUIT irc.b.test")
	alice.expect(irc.ERR_NOPRIVILEGES)
	b.Shutdown("going down")
	if q := alice.expect("QUIT"); q.Source != "Bob!~bob@127.0.0.1" || q.Params[0] != "irc.a.test irc.b.test" {
		t.Errorf("QUIT = %+v", q)
	}
	waitFor(t, "B to be gone", func() bool { return a.locked(func() bool { return len(a.servers) == 0 && a.users == 1 }) })
}

func TestNickCollision(t *testing.T) {
	a := hubServer(t, nil)
	older := users(t, a, "Same")[0]
	time.Sleep(1100 * time.Millisecond)
	b := leafServer(t, a, false)
	c := dial(t, b.Addrs()[0], false)
	c.send("NICK Same", "USER other 0 * :x") // a different user@host
	c.expect(irc.RPL_WELCOME)

	if err := b.connectLink(&b.cfg.Links[0]); err != nil {
		t.Fatal(err)
	}
	// Different user@host: the newer one goes.
	if e := c.expect("ERROR"); !strings.Contains(e.Params[0], "Nick collision") {
		t.Errorf("ERROR = %q", e.Params[0])
	}
	older.send("PING :alive")
	older.expect("PONG")
	waitFor(t, "one Same on B", func() bool {
		return b.locked(func() bool { s := b.clientLocked("Same"); return s != nil && s.server != nil })
	})
}

func TestLinkRefused(t *testing.T) {
	a := hubServer(t, nil)
	for name, lines := range map[string][]string{
		"Bad password":   {"PASS :wrong-password", "SERVER irc.b.test 1 1 1 J10 AC]]] +h :B"},
		"No link block":  {"PASS :" + linkPass, "SERVER irc.zz.test 1 1 1 J10 AC]]] +h :Z"},
		"already in use": {"PASS :" + linkPass, "SERVER irc.b.test 1 1 1 J10 AB]]] +h :B"},
		"Not a P10":      {"PASS :" + linkPass, "SERVER irc.b.test 1 1 1 TS6 AC]]] +h :B"},
		"Not registered": {"NICK x"},
	} {
		conn, err := net.Dial("tcp", a.ServerAddrs()[0].String())
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines {
			conn.Write([]byte(l + "\r\n"))
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(conn)
		found := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				break
			}
			if strings.HasPrefix(line, "ERROR") && strings.Contains(line, name) {
				found = true
			}
		}
		conn.Close()
		if !found {
			t.Errorf("%s: not refused with that reason", name)
		}
	}
}

// fakeServices is a scripted P10 server, standing in for newserv or
// Atheme: it links, introduces a service bot "Q", and lets the test send
// and read raw P10.
type fakeServices struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
	nums map[string]string // nick -> numeric, from the hub's burst
}

func linkServices(t *testing.T, hub *Server) *fakeServices {
	t.Helper()
	conn, err := net.Dial("tcp", hub.ServerAddrs()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	f := &fakeServices{t: t, conn: conn, r: bufio.NewReader(conn), nums: map[string]string{}}
	now := time.Now().Unix()
	f.send("PASS :" + linkPass)
	f.send("SERVER services.test 1 " + itoa(int(now)) + " " + itoa(int(now)) + " J10 ]]]]] +s :Services")
	f.send("]] N Q 2 " + itoa(int(now)) + " TheQBot CServe.test +iokd B]AAAB ]]AAA :The Q Bot")
	f.send("]] EB")
	for {
		pl := f.read()
		if pl.Token == "N" && len(pl.Params) > 7 {
			f.nums[pl.Params[0]] = pl.Params[len(pl.Params)-2]
		}
		if pl.Token == "EB" {
			break
		}
	}
	waitFor(t, "services linked", func() bool { return burstDone(hub) })
	return f
}

func (f *fakeServices) send(line string) {
	f.t.Helper()
	if _, err := f.conn.Write([]byte(line + "\r\n")); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeServices) read() p10.Line {
	f.t.Helper()
	f.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		line, err := f.r.ReadString('\n')
		if err != nil {
			f.t.Fatalf("services: %v", err)
		}
		if pl, ok := p10.Parse(line); ok {
			return pl
		}
	}
}

// expect reads until a line with the token.
func (f *fakeServices) expect(token string) p10.Line {
	f.t.Helper()
	for {
		if pl := f.read(); pl.Token == token {
			return pl
		}
	}
}

func TestServices(t *testing.T) {
	a := hubServer(t, func(c *config.Config) { c.CloakKey = testKey })
	u := users(t, a, "Alice", "Carol")
	alice, carol := u[0], u[1]
	joinAll("#chan", alice)
	alice.send("MODE Alice +x")
	alice.expect(irc.RPL_HOSTHIDDEN)

	f := linkServices(t, a)
	aliceNum := f.nums["Alice"]
	if len(aliceNum) != 5 || !strings.HasPrefix(aliceNum, "AB") {
		t.Fatalf("Alice's numeric = %q", aliceNum)
	}

	// /msg Q@CServe… reaches the bot only on its own server.
	alice.send("PRIVMSG Q@services.test :AUTH alice hunter2")
	if pl := f.expect("P"); pl.Source != aliceNum || pl.Params[0] != "]]AAA" || pl.Params[1] != "AUTH alice hunter2" {
		t.Errorf("P = %+v", pl)
	}
	alice.send("PRIVMSG Q@elsewhere.test :x")
	alice.expect(irc.ERR_NOSUCHNICK)

	// Services log her in: account in WHOIS and WHOX, account host.
	f.send("]] AC " + aliceNum + " alice")
	f.send("]]AAA O " + aliceNum + " :You are now logged in as alice.")
	if h := alice.expect(irc.RPL_HOSTHIDDEN); h.Params[1] != "alice.users.a.test" {
		t.Errorf("hidden host = %q", h.Params[1])
	}
	if n := alice.expect("NOTICE"); n.Source != "Q!TheQBot@CServe.test" || n.Params[1] != "You are now logged in as alice." {
		t.Errorf("NOTICE = %+v", n)
	}
	carol.send("WHOIS Alice", "WHO Alice %na")
	if m := carol.expect(irc.RPL_WHOISACCOUNT); m.Params[2] != "alice" {
		t.Errorf("330 = %q", params(m))
	}
	if m := carol.expect(irc.RPL_WHOSPCRPL); params(m) != "Carol Alice alice" {
		t.Errorf("354 = %q", params(m))
	}
	carol.send("WHOIS Q")
	carol.expectWhere(irc.RPL_WHOISOPERATOR, func(m irc.Message) bool { return strings.Contains(m.Params[2], "Network Service") })

	// The bot joins with ops; it cannot be kicked or killed.
	f.send("]]AAA J #chan")
	f.send("]] M #chan +o ]]AAA")
	alice.expectWhere("MODE", func(m irc.Message) bool { return params(m) == "#chan +o Q" })
	alice.send("KICK #chan Q")
	alice.expect(irc.ERR_ISCHANSERVICE)

	// Global notices.
	f.send("]] O $*.test :Network maintenance tonight")
	if n := carol.expect("NOTICE"); n.Source != "services.test" || n.Params[1] != "Network maintenance tonight" {
		t.Errorf("global NOTICE = %+v", n)
	}

	// Network G-lines are kept and listed.
	f.send("]] GL * +*@203.0.113.0/24 3600 1 1 :open proxy")
	waitFor(t, "the G-line", func() bool { return a.locked(func() bool { return len(a.glines) == 1 }) })

	// Services can kill.
	f.send("]]AAA D " + f.nums["Carol"] + " :CServe.test (ghosted)")
	if k := carol.expect("KILL"); k.Source != "Q!TheQBot@CServe.test" {
		t.Errorf("KILL = %+v", k)
	}
	if e := carol.expect("ERROR"); !strings.Contains(e.Params[0], "Killed (Q (ghosted))") {
		t.Errorf("ERROR = %q", e.Params[0])
	}
}

func TestRegisteringClientGivesWay(t *testing.T) {
	a := hubServer(t, nil)
	half := dial(t, a.Addrs()[0], false)
	half.send("NICK Taken") // no USER yet
	half.send("PING :x")
	half.expect("PONG")
	f := linkServices(t, a)
	f.send("]] N Taken 2 " + itoa(int(time.Now().Unix())) + " t host.test +i B]AAAB ]]AAB :x")
	if e := half.expect("ERROR"); !strings.Contains(e.Params[0], "Overridden") {
		t.Errorf("ERROR = %q", e.Params[0])
	}
	waitFor(t, "the remote Taken", func() bool {
		return a.locked(func() bool { c := a.clientLocked("Taken"); return c != nil && c.server != nil })
	})
}

// TestAthemeCompat replays P10 as Atheme's p10-generic and asuka modules
// write it (see modules/protocol/p10-generic.c), and checks that what
// GhostIRCd sends is what Atheme's parser expects.
func TestAthemeCompat(t *testing.T) {
	a := hubServer(t, nil)
	u := users(t, a, "Alice", "Bob")
	alice, bob := u[0], u[1]
	joinAll("#atheme", alice, bob)
	alice.send("MODE #atheme +kl sekrit 5", "JOIN &local")
	alice.expect(irc.RPL_ENDOFNAMES)

	// Atheme reads a burst's key before its limit, whatever the letters'
	// order; &channels must not be sent at all.
	conn, err := net.Dial("tcp", a.ServerAddrs()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	f := &fakeServices{t: t, conn: conn, r: bufio.NewReader(conn), nums: map[string]string{}}
	now := itoa(int(time.Now().Unix()))
	f.send("PASS :" + linkPass)
	f.send("SERVER services.test 1 " + now + " " + now + " J10 ]]]]] +s6 :Atheme IRC Services")
	f.send("]] N ChanServ 1 " + now + " ChanServ services.test +iok ]]]]]] ]]AAA :Channel Services")
	f.send("]] EB")
	var server, burst p10.Line
	for {
		pl := f.read()
		switch pl.Token {
		case "SERVER":
			server = pl
		case "N":
			f.nums[pl.Params[0]] = pl.Params[len(pl.Params)-2]
		case "B":
			if pl.Params[0] == "&local" {
				t.Error("&local was sent in the burst")
			}
			if pl.Params[0] == "#atheme" {
				burst = pl
			}
		}
		if pl.Token == "EB" {
			break
		}
	}
	if len(server.Params) < 8 { // Atheme needs at least 8
		t.Errorf("SERVER has %d parameters: %v", len(server.Params), server.Params)
	}
	if len(burst.Params) < 5 || !strings.HasPrefix(burst.Params[2], "+") ||
		strings.Index(burst.Params[2], "k") > strings.Index(burst.Params[2], "l") ||
		burst.Params[3] != "sekrit" || burst.Params[4] != "5" {
		t.Errorf("B = %v", burst.Params)
	}
	if pl := f.expect("EA"); pl.Source != "AB" {
		t.Errorf("EA from %q", pl.Source)
	}

	// Atheme's ping: G !<ts> <name> <ts>.
	f.send("]] G !1700000000.5 irc.a.test 1700000000.5")
	if pl := f.expect("Z"); pl.Source != "AB" {
		t.Errorf("Z = %+v", pl)
	}

	// ChanServ joins and is opped as Atheme does (J with a TS, then M
	// from the server without one), and sets a topic.
	f.send("]]AAA J #atheme " + now)
	f.send("]] M #atheme +o ]]AAA")
	f.send("]]AAA T #atheme 1 " + now + " :Welcome to #atheme")
	alice.expectWhere("TOPIC", func(m irc.Message) bool { return m.Source == "ChanServ!ChanServ@services.test" })

	// Notices to ops: WC. Bob is not an op.
	f.send("]]AAA WC #atheme :ops: please review")
	if n := alice.expectWhere("NOTICE", func(m irc.Message) bool { return m.Params[0] == "@#atheme" }); n.Params[1] != "ops: please review" {
		t.Errorf("WC = %+v", n)
	}
	bob.none("NOTICE")

	// A local op notice goes out as WC.
	alice.send("NOTICE @#atheme :ops only")
	if pl := f.expect("WC"); pl.Params[0] != "#atheme" || pl.Params[1] != "ops only" {
		t.Errorf("WC out = %+v", pl)
	}

	// G-lines: Atheme's 3-parameter form; realname G-lines are ignored.
	f.send("]] GL * +*@198.51.100.0/24 3600 :Drones")
	f.send("]] GL * +$Rbad*bot 3600 :Bots")
	waitFor(t, "the G-line", func() bool { return a.locked(func() bool { return len(a.glines) == 1 }) })

	// Login with a TS, as Atheme sends it, and user modes by nick.
	f.send("]] AC " + f.nums["Bob"] + " bob 1700000000")
	waitFor(t, "Bob's account", func() bool {
		return a.locked(func() bool { c := a.clientLocked("Bob"); return c != nil && c.account == "bob" })
	})
	alice.send("MODE Alice +i")
	if pl := f.expect("M"); pl.Params[0] != "Alice" || pl.Params[1] != "+i" {
		t.Errorf("user mode M = %+v (Atheme looks users up by nick)", pl)
	}

	// Atheme's kill: D <uid> :<host>!<nick> (<reason>).
	f.send("]]AAA D " + f.nums["Bob"] + " :services.test!ChanServ (Banned)")
	if e := bob.expect("ERROR"); !strings.Contains(e.Params[0], "Killed (ChanServ (Banned))") {
		t.Errorf("ERROR = %q", e.Params[0])
	}
}
