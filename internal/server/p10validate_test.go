package server

import (
	"strings"
	"testing"

	"github.com/lindb88/GhostIRCd/internal/p10"
)

func TestP10RejectsBadServers(t *testing.T) {
	for _, line := range []string{
		"]] S irc.c.test 2 1 1 J10 !!]]] + :bad numeric",
		"]] S nodots 2 1 1 J10 AD]]] + :no dot in the name",
		"]] S irc.*.test 2 1 1 J10 AD]]] + :wildcard",
		"]] S irc.c.test 2 1 1 J10 AD + :short numeric",
	} {
		a := hubServer(t, nil)
		f := linkServices(t, a)
		f.send(line)
		if !f.closed() {
			t.Errorf("%q did not close the link", line)
		}
		if a.locked(func() bool { return a.serverByNameLocked("irc.c.test") != nil }) {
			t.Errorf("%q added a server", line)
		}
	}
}

func TestP10RejectsBadUsers(t *testing.T) {
	a := hubServer(t, nil)
	f := linkServices(t, a)
	for _, tc := range []struct{ intro, num string }{
		{"]] N a!b 2 1 u h.test +i B]AAAB ]]AAB :bang in nick", "]]AAB"},
		{"]] N #chan 2 1 u h.test +i B]AAAB ]]AAC :channel as nick", "]]AAC"},
		{"]] N 9lives 2 1 u h.test +i B]AAAB ]]AAD :digit first", "]]AAD"},
		{"]] N fine 2 1 us@er h.test +i B]AAAB ]]AAE :at in user", "]]AAE"},
		{"]] N fine 2 1 user h!ost +i B]AAAB ]]AAF :bang in host", "]]AAF"},
		{"]] N fine 2 1 user *.test B]AAAB ]]AAG :wildcard host", "]]AAG"},
	} {
		f.send(tc.intro)
		if pl := f.expect("D"); pl.Params[0] != tc.num {
			t.Errorf("%q: D for %q", tc.intro, pl.Params[0])
		}
	}
	// A bad numeric is refused without a kill (there is nobody to kill).
	f.send("]] N okay 2 1 u h.test +i B]AAAB ]]!!! :bad numeric")
	f.sync2()
	a.locked(func() bool {
		for _, n := range []string{"a!b", "#chan", "9lives", "fine", "okay"} {
			if a.clientLocked(n) != nil {
				t.Errorf("%q was added", n)
			}
		}
		return true
	})

	// A nick change to something invalid removes the user.
	if a.locked(func() bool { return a.clientLocked("Q") == nil }) {
		t.Fatal("Q missing")
	}
	f.send("]]AAA N bad@nick 1700000000")
	if pl := f.expect("D"); pl.Params[0] != "]]AAA" {
		t.Errorf("D for %q", pl.Params[0])
	}
	if a.locked(func() bool { return a.clientLocked("Q") != nil || a.clientLocked("bad@nick") != nil }) {
		t.Error("the user with the invalid nick change is still there")
	}
}

// sync2 is sync for a services peer (numeric ]]).
func (f *fakeServices) sync2() {
	f.t.Helper()
	f.send("]] G :sync")
	f.expect("Z")
}

func TestP10HandshakeBadNumeric(t *testing.T) {
	a := hubServer(t, nil)
	conn := dialServer(t, a)
	conn.Write([]byte("PASS :" + linkPass + "\r\nSERVER irc.b.test 1 1 1 J10 !!]]] +h :B\r\n"))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), "Bad numeric") {
		t.Errorf("got %q", buf[:n])
	}
}

// A panic while handling a line closes that link, and the server goes on.
func TestP10PanicClosesLink(t *testing.T) {
	s, l := fuzzNetwork(t)
	s.mu.Lock()
	s.numerics = nil // the next introduction will panic writing to it
	l.handleSafely("AC N boom 2 1 u h.test B]AAAB ACAAB :x")
	s.mu.Unlock()
	select {
	case <-l.done:
	default:
		t.Fatal("the link was not closed")
	}
	if l.reason != "Protocol error" {
		t.Errorf("reason = %q", l.reason)
	}
}

func TestP10Validators(t *testing.T) {
	for _, ok := range []string{"irc.example.net", "services.int", "a-b.c_d.e"} {
		if !p10.ValidServerName(ok) {
			t.Errorf("ValidServerName(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "nodot", ".lead", "a*.b", "a b.c", "a!b.c", strings.Repeat("a", 64) + ".b"} {
		if p10.ValidServerName(bad) {
			t.Errorf("ValidServerName(%q) = true", bad)
		}
	}
	if !p10.ValidServerNumeric("]]") || p10.ValidServerNumeric("!A") || p10.ValidServerNumeric("ABC") {
		t.Error("ValidServerNumeric")
	}
	if !p10.ValidClientNumeric("ABAAC") || p10.ValidClientNumeric("ABAA") || p10.ValidClientNumeric("AB!AC") {
		t.Error("ValidClientNumeric")
	}
}
