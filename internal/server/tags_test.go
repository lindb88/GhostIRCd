package server

import (
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

func TestMessageTags(t *testing.T) {
	s := testServer(t, nil)
	alice := capUser(t, s, "Alice", "message-tags", "echo-message")
	bob := capUser(t, s, "Bob", "message-tags")
	carol := users(t, s, "Carol")[0]
	joinAll("#tags", alice, bob, carol)

	alice.send("@+draft/reply=abc123;+typing=done;+example.com/x=1;notclient=x;+bad_key=1;+/x=2 PRIVMSG #tags :hello")
	got := bob.expect("PRIVMSG")
	if got.Tags["msgid"] == "" || got.Tags["+draft/reply"] != "abc123" || got.Tags["+typing"] != "done" || got.Tags["+example.com/x"] != "1" {
		t.Errorf("tags at Bob = %v", got.Tags)
	}
	for _, k := range []string{"notclient", "+bad_key", "+/x"} {
		if _, ok := got.Tags[k]; ok {
			t.Errorf("tag %q passed on: %v", k, got.Tags)
		}
	}
	echo := alice.expect("PRIVMSG")
	if echo.Tags["msgid"] != got.Tags["msgid"] || echo.Tags["+draft/reply"] != "abc123" {
		t.Errorf("echo tags %v, Bob's %v", echo.Tags, got.Tags)
	}
	if plain := carol.expect("PRIVMSG"); plain.Tags != nil || params(plain) != "#tags hello" {
		t.Errorf("without message-tags: %+v", plain)
	}

	// Each message gets its own msgid.
	alice.send("PRIVMSG Bob :private")
	p := bob.expect("PRIVMSG")
	if p.Tags["msgid"] == "" || p.Tags["msgid"] == got.Tags["msgid"] {
		t.Errorf("msgid %q after %q", p.Tags["msgid"], got.Tags["msgid"])
	}
	if e := alice.expect("PRIVMSG"); e.Tags["msgid"] != p.Tags["msgid"] {
		t.Errorf("private echo msgid %q, want %q", e.Tags["msgid"], p.Tags["msgid"])
	}
}

func TestTagmsg(t *testing.T) {
	s := testServer(t, nil)
	alice := capUser(t, s, "Alice", "message-tags", "echo-message")
	bob := capUser(t, s, "Bob", "message-tags")
	carol := users(t, s, "Carol")[0]
	joinAll("#t", alice, bob, carol)

	alice.send("@+typing=active TAGMSG #t")
	m := bob.expect("TAGMSG")
	if m.Source != "Alice!~alice@127.0.0.1" || params(m) != "#t" || m.Tags["+typing"] != "active" || m.Tags["msgid"] == "" {
		t.Errorf("TAGMSG = %+v", m)
	}
	alice.expect("TAGMSG") // echo

	// A reaction to Bob's message, privately.
	alice.send("@+draft/react=👍;+draft/reply=xyz TAGMSG Bob")
	if r := bob.expect("TAGMSG"); r.Tags["+draft/react"] != "👍" || r.Tags["+draft/reply"] != "xyz" || params(r) != "Bob" {
		t.Errorf("reaction = %+v", r)
	}
	alice.expect("TAGMSG")

	// Carol, without message-tags, sees none of it.
	alice.send("PRIVMSG #t :marker")
	carol.expect("PRIVMSG")
	carol.none("TAGMSG")

	alice.send("TAGMSG #nonexistent")
	alice.expect(irc.ERR_NOSUCHCHANNEL)
}

func TestAccountTag(t *testing.T) {
	s := testServer(t, nil)
	alice := users(t, s, "Alice")[0]
	bob := capUser(t, s, "Bob", "account-tag")
	joinAll("#a", alice, bob)
	s.mu.Lock()
	s.clientLocked("Alice").account = "alicea"
	s.mu.Unlock()
	alice.send("PRIVMSG #a :hi")
	if m := bob.expect("PRIVMSG"); m.Tags["account"] != "alicea" || m.Tags["msgid"] != "" {
		t.Errorf("account-tag only: %v", m.Tags)
	}
}

func TestLabeledResponse(t *testing.T) {
	s := testServer(t, nil)
	c := capUser(t, s, "Lab", "labeled-response", "batch")
	joinAll("#l", c, users(t, s, "Other")[0])

	c.send("@label=one PING :x")
	if m := c.expect("PONG"); m.Tags["label"] != "one" {
		t.Errorf("single reply: %+v", m)
	}

	c.send("@label=two NAMES #l")
	start := c.expect("BATCH")
	if start.Tags["label"] != "two" || len(start.Params) != 2 || start.Params[1] != "labeled-response" || !strings.HasPrefix(start.Params[0], "+") {
		t.Fatalf("batch start = %+v", start)
	}
	id := start.Params[0][1:]
	for _, want := range []string{irc.RPL_NAMREPLY, irc.RPL_ENDOFNAMES} {
		if m := c.expect(want); m.Tags["batch"] != id || m.Tags["label"] != "" {
			t.Errorf("%s in batch: %v", want, m.Tags)
		}
	}
	if end := c.expect("BATCH"); end.Params[0] != "-"+id {
		t.Errorf("batch end = %+v", end)
	}

	c.send("@label=three PONG :x")
	if m := c.expect("ACK"); m.Tags["label"] != "three" {
		t.Errorf("no reply: %+v", m)
	}

	// Without labeled-response, a label changes nothing.
	plain := users(t, s, "Plain")[0]
	plain.send("@label=four PING :x")
	if m := plain.expect("PONG"); m.Tags != nil {
		t.Errorf("label without the cap: %+v", m)
	}
}

// Other users' messages that arrive while a labeled command runs are not
// part of its replies: only lines queued by the goroutine running the
// command are. Done here by hand, so the timing is certain.
func TestLabeledResponseIgnoresOthers(t *testing.T) {
	s := testServer(t, nil)
	c := capUser(t, s, "Lab", "labeled-response", "batch")
	s.mu.Lock()
	lab := s.clientLocked("Lab")
	s.mu.Unlock()

	lab.beginLabel() // this goroutine plays the command
	lab.sendLine(":irc.test.net NOTICE Lab :reply one")
	done := make(chan struct{})
	go func() { // another user's message, from another goroutine
		lab.sendLine(":Other!o@h PRIVMSG Lab :not a reply")
		close(done)
	}()
	<-done
	lab.sendLine(":irc.test.net NOTICE Lab :reply two")
	lab.endLabel("L1")

	other := c.expect("PRIVMSG")
	if other.Tags["batch"] != "" || other.Tags["label"] != "" {
		t.Errorf("another user's message in the labeled response: %+v", other)
	}
	start := c.expect("BATCH")
	if start.Tags["label"] != "L1" {
		t.Fatalf("batch start = %+v", start)
	}
	for i := 0; i < 2; i++ {
		if m := c.expect("NOTICE"); m.Tags["batch"] != start.Params[0][1:] {
			t.Errorf("reply outside the batch: %+v", m)
		}
	}
	c.expect("BATCH")
}

func TestTagLimits(t *testing.T) {
	s := testServer(t, nil)
	alice := capUser(t, s, "Alice", "message-tags")
	bob := capUser(t, s, "Bob", "message-tags", "server-time")
	joinAll("#big", alice, bob)

	// Client tags past 4094 bytes: refused.
	alice.send("@+x=" + strings.Repeat("a", 4100) + " PRIVMSG #big :too much")
	alice.expect(irc.ERR_INPUTTOOLONG)
	bob.none("PRIVMSG")

	// Big tags and a long message: the message is not cut for the tags.
	text := strings.Repeat("b", 400)
	alice.send("@+x=" + strings.Repeat("a", 3000) + " PRIVMSG #big :" + text)
	m := bob.expect("PRIVMSG")
	if m.Params[1] != text || len(m.Tags["+x"]) != 3000 || m.Tags["time"] == "" {
		t.Errorf("got text of %d bytes, tag of %d", len(m.Params[1]), len(m.Tags["+x"]))
	}
}

func TestTagsFromRemoteUsers(t *testing.T) {
	a := hubServer(t, nil)
	c := capUser(t, a, "Watcher", "message-tags", "account-tag")
	joinAll("#net", c)
	f := linkServices(t, a)
	f.send("]] AC ]]AAA qaccount")
	f.send("]]AAA J #net " + itoa(int(time.Now().Unix())))
	c.expect("JOIN")
	f.send("]]AAA P #net :from afar")
	m := c.expect("PRIVMSG")
	if m.Tags["msgid"] == "" || m.Tags["account"] != "qaccount" {
		t.Errorf("remote message tags = %v", m.Tags)
	}
}

// One valid line with large tags costs a few seconds of flood lag, not
// half a minute: tags are charged far less than message text.
func TestLargeTagsAreNotAFlood(t *testing.T) {
	c := &Client{s: &Server{floodLag: 2 * time.Second}, done: make(chan struct{})}
	start := time.Now()
	if !c.floodWait(400, 4000) {
		t.Fatal("floodWait refused")
	}
	if lag := c.lag.Sub(start); lag > 10*time.Second || lag < 7*time.Second {
		t.Errorf("one line with 4000 bytes of tags costs %v of lag; want about 8s (2s + 3s for the text + 3s for the tags)", lag)
	}
	c2 := &Client{s: &Server{floodLag: 2 * time.Second}, done: make(chan struct{})}
	c2.floodWait(480, 0)
	if lag := c2.lag.Sub(start); lag < 5*time.Second || lag > 7*time.Second {
		t.Errorf("a 480-byte line without tags costs %v; ircu's rule says 6s", lag)
	}
}
