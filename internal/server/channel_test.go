package server

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

// users connects and registers each nick, in order.
func users(t *testing.T, s *Server, nicks ...string) []*testClient {
	t.Helper()
	var cs []*testClient
	for _, n := range nicks {
		c := dial(t, s.Addrs()[0], false)
		c.register(n)
		cs = append(cs, c)
	}
	return cs
}

// joinAll has each client join ch, the first one creating it.
func joinAll(ch string, cs ...*testClient) {
	for _, c := range cs {
		c.send("JOIN " + ch)
		c.expect(irc.RPL_ENDOFNAMES)
	}
}

func params(m irc.Message) string { return strings.Join(m.Params, " ") }

func TestJoinPartMessage(t *testing.T) {
	s := testServer(t, nil)
	u := users(t, s, "Alice", "Bob")
	alice, bob := u[0], u[1]

	alice.send("JOIN #Ghost")
	if j := alice.expect("JOIN"); j.Source != "Alice!~alice@127.0.0.1" || j.Params[0] != "#Ghost" {
		t.Errorf("JOIN = %+v", j)
	}
	if m := alice.expect("MODE"); params(m) != "#Ghost +nt" {
		t.Errorf("MODE = %q", params(m))
	}
	if n := alice.expect(irc.RPL_NAMREPLY); params(n) != "Alice = #Ghost @Alice" {
		t.Errorf("NAMES = %q", params(n))
	}

	bob.send("JOIN #ghost") // a different case is the same channel
	if j := alice.expect("JOIN"); j.Source != "Bob!~bob@127.0.0.1" {
		t.Errorf("JOIN seen by Alice = %+v", j)
	}
	if n := bob.expect(irc.RPL_NAMREPLY); !strings.Contains(n.Params[3], "@Alice") || !strings.Contains(n.Params[3], "Bob") {
		t.Errorf("NAMES = %q", params(n))
	}
	bob.expect(irc.RPL_ENDOFNAMES)

	bob.send("PRIVMSG #ghost :hello there")
	if m := alice.expect("PRIVMSG"); m.Source != "Bob!~bob@127.0.0.1" || params(m) != "#Ghost hello there" {
		t.Errorf("PRIVMSG = %+v", m)
	}
	bob.none("PRIVMSG") // no echo to the sender

	alice.send("PRIVMSG bob,Bob :hi") // duplicate targets get one copy
	if m := bob.expect("PRIVMSG"); params(m) != "Bob hi" {
		t.Errorf("private PRIVMSG = %+v", m)
	}
	bob.none("PRIVMSG")

	alice.send("PRIVMSG Nobody :x", "PRIVMSG #nowhere :x", "PRIVMSG", "PRIVMSG Bob")
	alice.expect(irc.ERR_NOSUCHNICK)
	alice.expect(irc.ERR_NOSUCHCHANNEL)
	alice.expect(irc.ERR_NORECIPIENT)
	alice.expect(irc.ERR_NOTEXTTOSEND)
	alice.send("NOTICE Nobody :x")
	alice.none(irc.ERR_NOSUCHNICK) // NOTICE never gets errors

	bob.send("PART #ghost :see you")
	if p := alice.expect("PART"); p.Source != "Bob!~bob@127.0.0.1" || params(p) != "#Ghost see you" {
		t.Errorf("PART = %+v", p)
	}
	bob.send("PART #ghost")
	bob.expect(irc.ERR_NOTONCHANNEL)

	alice.send("JOIN 0")
	alice.expect("PART")
	alice.send("LUSERS")
	alice.none(irc.RPL_LUSERCHANNELS) // the empty channel is gone
}

func TestQuitAndNickSeenByPeers(t *testing.T) {
	s := testServer(t, nil)
	u := users(t, s, "Alice", "Bob")
	alice, bob := u[0], u[1]
	joinAll("#a", alice, bob)
	joinAll("#b", alice, bob)

	bob.send("NICK Robert")
	if n := alice.expect("NICK"); n.Source != "Bob!~bob@127.0.0.1" || n.Params[0] != "Robert" {
		t.Errorf("NICK = %+v", n)
	}
	alice.none("NICK") // once, though they share two channels

	bob.send("QUIT :gone fishing")
	if q := alice.expect("QUIT"); q.Source != "Robert!~bob@127.0.0.1" || q.Params[0] != "Quit: gone fishing" {
		t.Errorf("QUIT = %+v", q)
	}
	alice.none("QUIT")
	alice.send("NAMES #a")
	if n := alice.expect(irc.RPL_NAMREPLY); n.Params[3] != "@Alice" {
		t.Errorf("NAMES after quit = %q", n.Params[3])
	}
}

func TestChannelModes(t *testing.T) {
	s := testServer(t, nil)
	u := users(t, s, "Alice", "Bob", "Carol", "Dave", "Eve")
	alice, bob, carol, dave, eve := u[0], u[1], u[2], u[3], u[4]
	joinAll("#c", alice, bob)

	bob.send("MODE #c +m")
	bob.expect(irc.ERR_CHANOPRIVSNEEDED)

	alice.send("MODE #c +m")
	if m := bob.expect("MODE"); params(m) != "#c +m" {
		t.Errorf("MODE = %q", params(m))
	}
	bob.send("PRIVMSG #c :can I talk?")
	bob.expect(irc.ERR_CANNOTSENDTOCHAN)
	alice.send("MODE #c +v Bob")
	if m := bob.expect("MODE"); params(m) != "#c +v Bob" {
		t.Errorf("MODE = %q", params(m))
	}
	bob.send("PRIVMSG #c :now I can")
	alice.expect("PRIVMSG")

	alice.send("MODE #c +ik-m secret")
	if m := bob.expect("MODE"); params(m) != "#c +ik-m secret" {
		t.Errorf("MODE = %q", params(m))
	}
	carol.send("JOIN #c")
	carol.expect(irc.ERR_INVITEONLYCHAN)
	bob.send("INVITE Carol #c")
	bob.expect(irc.ERR_CHANOPRIVSNEEDED) // only ops may invite to +i
	alice.send("INVITE Carol #c")
	if r := alice.expect(irc.RPL_INVITING); params(r) != "Alice Carol #c" {
		t.Errorf("341 = %q", params(r))
	}
	if i := carol.expect("INVITE"); i.Source != "Alice!~alice@127.0.0.1" || params(i) != "Carol #c" {
		t.Errorf("INVITE = %+v", i)
	}
	carol.send("JOIN #c") // the invitation gets past +i and +k
	carol.expect(irc.RPL_ENDOFNAMES)

	alice.send("MODE #c -i")
	alice.expect("MODE")
	dave.send("JOIN #c")
	dave.expect(irc.ERR_BADCHANNELKEY)
	dave.send("JOIN #c secret")
	dave.expect(irc.RPL_ENDOFNAMES)

	alice.send("MODE #c +l 4")
	alice.expect("MODE")
	eve.send("JOIN #c secret")
	eve.expect(irc.ERR_CHANNELISFULL)

	alice.send("MODE #c -l+b eve")
	if m := alice.expect("MODE"); params(m) != "#c -l+b eve!*@*" {
		t.Errorf("MODE = %q", params(m))
	}
	eve.send("JOIN #c secret")
	eve.expect(irc.ERR_BANNEDFROMCHAN)
	alice.send("MODE #c b")
	if b := alice.expect(irc.RPL_BANLIST); b.Params[2] != "eve!*@*" || b.Params[3] != "Alice" {
		t.Errorf("367 = %q", params(b))
	}
	alice.expect(irc.RPL_ENDOFBANLIST)

	alice.send("MODE #c")
	if m := alice.expect(irc.RPL_CHANNELMODEIS); params(m) != "Alice #c +nt k secret" && params(m) != "Alice #c +ntk secret" {
		t.Errorf("324 for a member = %q", params(m))
	}
	eve.send("MODE #c")
	if m := eve.expect(irc.RPL_CHANNELMODEIS); !strings.HasSuffix(params(m), " *") {
		t.Errorf("324 for an outsider shows the key: %q", params(m))
	}

	alice.send("MODE #c +o Nobody", "MODE #c +o Eve", "MODE #c +X")
	alice.expect(irc.ERR_NOSUCHNICK)
	alice.expect(irc.ERR_USERNOTINCHANNEL)
	alice.expect(irc.ERR_UNKNOWNMODE)

	// +s and +p exclude each other: the later one wins.
	alice.send("MODE #c +sp")
	if m := alice.expect("MODE"); params(m) != "#c +s-s+p" {
		t.Errorf("MODE +sp = %q", params(m))
	}
	alice.send("MODE #c")
	if m := alice.expect(irc.RPL_CHANNELMODEIS); m.Params[2] != "+nptk" {
		t.Errorf("324 after +sp = %q", params(m))
	}
}

func TestTopicAndKick(t *testing.T) {
	s := testServer(t, nil)
	u := users(t, s, "Alice", "Bob", "Carol")
	alice, bob, carol := u[0], u[1], u[2]
	joinAll("#t", alice, bob)

	alice.send("TOPIC #t :Welcome to the ghost house")
	if m := bob.expect("TOPIC"); m.Source != "Alice!~alice@127.0.0.1" || params(m) != "#t Welcome to the ghost house" {
		t.Errorf("TOPIC = %+v", m)
	}
	bob.send("TOPIC #t :mine now")
	bob.expect(irc.ERR_CHANOPRIVSNEEDED) // +t is on by default

	carol.send("JOIN #t")
	if m := carol.expect(irc.RPL_TOPIC); m.Params[2] != "Welcome to the ghost house" {
		t.Errorf("332 = %q", params(m))
	}
	if m := carol.expect(irc.RPL_TOPICWHOTIME); m.Params[2] != "Alice" {
		t.Errorf("333 = %q", params(m))
	}

	bob.send("KICK #t Carol")
	bob.expect(irc.ERR_CHANOPRIVSNEEDED)
	alice.send("KICK #t Bob,Nobody :out you go")
	if k := carol.expect("KICK"); params(k) != "#t Bob out you go" {
		t.Errorf("KICK = %q", params(k))
	}
	bob.expect("KICK")
	alice.expect(irc.ERR_USERNOTINCHANNEL)
	bob.send("PRIVMSG #t :let me back")
	bob.expect(irc.ERR_CANNOTSENDTOCHAN) // +n
	carol.none("PRIVMSG")
}

func TestWhoWhoisAway(t *testing.T) {
	s := testServer(t, nil)
	u := users(t, s, "Alice", "Bob")
	alice, bob := u[0], u[1]
	joinAll("#w", alice, bob)

	alice.send("WHO #w")
	w := alice.expectWhere(irc.RPL_WHOREPLY, func(m irc.Message) bool { return m.Params[5] == "Alice" })
	if params(w) != "Alice #w ~alice 127.0.0.1 irc.test.net Alice H@ 0 Test User" {
		t.Errorf("352 = %q", params(w))
	}
	alice.expect(irc.RPL_ENDOFWHO)

	// WHOX: fields come back in ircu's order (t u n f), whatever the request order.
	alice.send("WHO #w %nfut,42")
	x := alice.expectWhere(irc.RPL_WHOSPCRPL, func(m irc.Message) bool { return m.Params[3] == "Bob" })
	if params(x) != "Alice 42 ~bob Bob H" {
		t.Errorf("354 = %q", params(x))
	}
	alice.expect(irc.RPL_ENDOFWHO)
	alice.send("WHO Bob n%nar")
	if x := alice.expect(irc.RPL_WHOSPCRPL); params(x) != "Alice Bob 0 Test User" {
		t.Errorf("354 = %q", params(x))
	}

	bob.send("AWAY :out for lunch")
	bob.expect(irc.RPL_NOWAWAY)
	alice.send("PRIVMSG Bob :you there?")
	if a := alice.expect(irc.RPL_AWAY); params(a) != "Alice Bob out for lunch" {
		t.Errorf("301 = %q", params(a))
	}

	alice.send("WHOIS Bob")
	if m := alice.expect(irc.RPL_WHOISUSER); params(m) != "Alice Bob ~bob 127.0.0.1 * Test User" {
		t.Errorf("311 = %q", params(m))
	}
	if m := alice.expect(irc.RPL_WHOISCHANNELS); m.Params[2] != "#w" {
		t.Errorf("319 = %q", params(m))
	}
	alice.expect(irc.RPL_WHOISSERVER)
	alice.expect(irc.RPL_AWAY)
	alice.expect(irc.RPL_WHOISIDLE)
	alice.expect(irc.RPL_ENDOFWHOIS)
	alice.send("WHOIS Nobody")
	alice.expect(irc.ERR_NOSUCHNICK)

	alice.send("ISON Bob nobody alice")
	if m := alice.expect(irc.RPL_ISON); m.Params[1] != "Bob Alice" {
		t.Errorf("303 = %q", params(m))
	}
	alice.send("USERHOST Bob Alice")
	if m := alice.expect(irc.RPL_USERHOST); m.Params[1] != "Bob=-~bob@127.0.0.1 Alice=+~alice@127.0.0.1" {
		t.Errorf("302 = %q", params(m))
	}
	bob.send("AWAY")
	bob.expect(irc.RPL_UNAWAY)
}

func TestSecretChannel(t *testing.T) {
	s := testServer(t, nil)
	u := users(t, s, "Alice", "Bob")
	alice, bob := u[0], u[1]
	joinAll("#hidden", alice)
	joinAll("#open", alice)
	alice.send("MODE #hidden +s")
	alice.expect("MODE")

	bob.send("LIST")
	bob.expectWhere(irc.RPL_LIST, func(m irc.Message) bool { return m.Params[1] == "#open" })
	bob.none(irc.RPL_LIST)
	bob.send("NAMES #hidden")
	bob.none(irc.RPL_NAMREPLY)
	bob.send("WHOIS Alice")
	if m := bob.expect(irc.RPL_WHOISCHANNELS); m.Params[2] != "@#open" {
		t.Errorf("319 shows a secret channel: %q", params(m))
	}
	bob.send("WHO #hidden")
	bob.none(irc.RPL_WHOREPLY)
}

func TestStatusMsg(t *testing.T) {
	s := testServer(t, nil)
	u := users(t, s, "Alice", "Bob", "Carol")
	alice, bob, carol := u[0], u[1], u[2]
	joinAll("#s", alice, bob, carol)
	alice.send("MODE #s +v Bob")
	carol.expect("MODE")

	carol.send("PRIVMSG +#s :to ops and voices")
	if m := bob.expect("PRIVMSG"); params(m) != "+#s to ops and voices" {
		t.Errorf("PRIVMSG = %q", params(m))
	}
	alice.expect("PRIVMSG")
	carol.send("PRIVMSG @#s :ops only")
	alice.expectWhere("PRIVMSG", func(m irc.Message) bool { return m.Params[0] == "@#s" })
	bob.none("PRIVMSG")
}

func TestJoinLimits(t *testing.T) {
	s := testServer(t, nil)
	c := users(t, s, "Joiner")[0]
	c.send("JOIN #", "JOIN nochan")
	c.expect(irc.ERR_NOSUCHCHANNEL)
	c.expect(irc.ERR_NOSUCHCHANNEL)
	var names []string
	for i := 0; i < maxChannels+1; i++ {
		names = append(names, fmt.Sprintf("#c%d", i))
	}
	c.send("JOIN " + strings.Join(names, ","))
	if m := c.expect(irc.ERR_TOOMANYCHANNELS); m.Params[1] != fmt.Sprintf("#c%d", maxChannels) {
		t.Errorf("405 = %q", params(m))
	}
}

// TestConcurrentChannels has many clients join, talk, change nick, part and
// quit at once; run with -race it checks the locking, and the timeouts in
// the helpers catch deadlocks.
func TestConcurrentChannels(t *testing.T) {
	s := testServer(t, nil)
	const n = 15
	watcher := users(t, s, "Watcher")[0]
	joinAll("#busy", watcher)

	done := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			c, err := net.Dial("tcp", s.Addrs()[0].String())
			if err != nil {
				done <- err
				return
			}
			defer c.Close()
			nick := fmt.Sprintf("user%d", i)
			fmt.Fprintf(c, "NICK %s\r\nUSER %s 0 * :x\r\nJOIN #busy,#side%d\r\n", nick, nick, i%3)
			for j := 0; j < 10; j++ {
				fmt.Fprintf(c, "PRIVMSG #busy :msg %d\r\nNAMES #busy\r\nWHO #busy %%nf\r\n", j)
				if j == 5 {
					fmt.Fprintf(c, "NICK %s_\r\nPART #side%d\r\nJOIN #side%d\r\n", nick, i%3, (i+1)%3)
				}
			}
			fmt.Fprintf(c, "QUIT :done\r\n")
			// Read until the server closes the connection.
			c.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, err = io.Copy(io.Discard, c)
			done <- err
		}(i)
	}
	for i := 0; i < n; i++ {
		if err := <-done; err != nil {
			t.Fatalf("client: %v", err)
		}
	}
	// Everyone has quit; the watcher is alone again.
	time.Sleep(100 * time.Millisecond)
	watcher.send("NAMES #busy")
	if m := watcher.expect(irc.RPL_NAMREPLY); m.Params[3] != "@Watcher" {
		t.Errorf("NAMES = %q", m.Params[3])
	}
	s.mu.Lock()
	left := len(s.channels)
	s.mu.Unlock()
	if left != 1 {
		t.Errorf("%d channels left, want 1", left)
	}
}
