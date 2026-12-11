package server

import (
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
)

// fuzzNetwork is a server with a linked peer irc.b.test (numeric AC,
// trusted as services so that every command is tried), a remote user
// ACAAA, a local user ABAAA, and #c with both in it.
func fuzzNetwork(t testing.TB) (*Server, *link) {
	cfg := config.Defaults()
	cfg.ServerName = "irc.a.test"
	cfg.Numeric = 1
	cfg.CloakKey = testKey
	cfg.Uworld = []string{"irc.b.test"}
	cfg.Links = []config.Link{{Name: "irc.b.test", Password: linkPass}}
	s, err := New(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	t.Cleanup(func() { c1.Close(); c2.Close() })
	l := s.newLink(c1, false, &cfg.Links[0])
	node := &serverNode{name: "irc.b.test", desc: "B", numeric: "AC", hops: 1, via: l, uworld: true}
	l.node, l.state = node, linkUp
	s.links[l] = struct{}{}
	s.servers["AC"], s.serverNames["irc.b.test"] = node, node

	remote := s.newRemoteClient(node)
	remote.nick, remote.num, remote.user, remote.host, remote.realHost, remote.ip = "joe", "ACAAA", "joe", "b.test", "b.test", "192.0.2.1"
	s.addRemoteUserLocked(remote)

	local := newClient(s, c2, "127.0.0.1", false)
	local.nick, local.user, local.realname = "Local", "~local", "x"
	s.nicks["local"] = local
	s.markRegistered(local)

	ch := newChannel("#c")
	s.channels["#c"] = ch
	ch.members[local] = &member{op: true}
	ch.members[remote] = &member{}
	local.channels[ch], remote.channels[ch] = struct{}{}, struct{}{}
	return s, l
}

var fuzzSeeds = []string{
	"AC G !1700000000.5 irc.a.test 1700000000.5", "AC Z AC :x", "AC EB", "AC EA",
	"AC S irc.c.test 2 1 1 J10 AD]]] +s :C", "AC SQ irc.c.test 0 :gone", "AC SQ irc.b.test 0 :x",
	"AC N new 2 1700000000 u h.test +iowrxk acct B]AAAB ACAAB :Real Name",
	"AC N joe 2 1 u h +r a:1:2 _AAB ACAAC :x", "ACAAA N joe2 1700000001", "ACAAA N Local 1",
	"ACAAA Q :bye", "ACAAA D ABAAA :x!y (z)", "AC D ACAAA", "ACAAA J #c,#d,&e 1700000000", "ACAAA J 0",
	"ACAAA C #new 1700000000", "ACAAA L #c :bye", "ACAAA K #c ABAAA :out",
	"AC B #c 1 +ntklim key 5 ACAAA:ov,ABAAA :%*!*@x *!*@y", "AC B #z 9 ACAAA:999", "AC B #c",
	"ACAAA M #c +ov-bkl ABAAA ACAAA *!*@x key 1", "ACAAA M joe +iwxo-k", "AC OM #c +o ACAAA",
	"AC CM #c ovbklimnpst", "ACAAA T #c 1 2 :topic", "ACAAA T #c :t",
	"ACAAA P #c :hi", "ACAAA P @#c :ops", "ACAAA O ABAAA :n", "ACAAA P Local@irc.a.test :x",
	"AC O $*.test :global", "ACAAA WC #c :w", "ACAAA WV #c :w", "ACAAA I Local #c 1",
	"ACAAA A :away", "ACAAA A", "AC AC ABAAA acct 1", "AC AC ABAAA R acct", "AC AC ABAAA U",
	"ACAAA WA :wallops", "AC GL * +*@192.0.2.0/24 60 1 1 :r", "AC GL * -*@192.0.2.0/24",
	"AC GL * +$Rbad 60 :x", "AC GL * !+*@* 60 :x", "AC 301 ABAAA joe :away", "AC 999",
	"AC DS :desync", "ERROR :bye", "AC", "AC B", "AC N", "AC S", "AC GL", "AC GL *",
	"ACAAA M #c", "ACAAA M", "AC T #c", ":irc.b.test G x", "ACAAA P", "ACAAA K #c",
}

// FuzzP10Dispatch feeds arbitrary lines from a linked server to the
// dispatcher: none may panic.
func FuzzP10Dispatch(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	f.Add(strings.Join(fuzzSeeds, "\n"))
	f.Fuzz(func(t *testing.T, input string) {
		s, l := fuzzNetwork(t)
		for _, line := range strings.Split(input, "\n") {
			s.mu.Lock()
			l.handle(line)
			s.mu.Unlock()
		}
	})
}

// TestP10MalformedLines runs the seeds, malformed ones included, and some
// more broken lines, in one session.
func TestP10MalformedLines(t *testing.T) {
	s, l := fuzzNetwork(t)
	lines := append([]string{}, fuzzSeeds...)
	lines = append(lines, "AC N x 1 1 u h +r", "AC N x 1 1 u h +rrrr a b c d e f", "AC B #c 1 +k",
		"AC B #c 1 +l", "AC M #c +l x", "ACAAA M #c +o", "AC S x 1 1 1 J10 A :x", "AC S x 1 1 1 J10 !!!!! + :x",
		"AC N x 1 1 u h AAAAAA ACAA :short numeric", "AC N x 1 1 u h AAAAAA !!!!! :bad numeric",
		strings.Repeat("A", 2000), "\x00\x01 \x02", "AC P", "AC P #c", "AC I", "AC AC", "AC D", "AC K")
	start := time.Now()
	for _, line := range lines {
		s.mu.Lock()
		l.handle(line)
		s.mu.Unlock()
	}
	if time.Since(start) > 5*time.Second {
		t.Error("too slow")
	}
}
