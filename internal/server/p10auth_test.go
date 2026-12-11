package server

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

// linkPeer links a scripted P10 server (not uworld) named irc.b.test,
// numeric AC, with a plain user joe (ACAAA) and an operator boss (ACAAB).
func linkPeer(t *testing.T, hub *Server) *fakeServices {
	t.Helper()
	conn, err := net.Dial("tcp", hub.ServerAddrs()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	f := &fakeServices{t: t, conn: conn, r: bufio.NewReader(conn), nums: map[string]string{}}
	now := itoa(int(time.Now().Unix()))
	f.send("PASS :" + linkPass)
	f.send("SERVER irc.b.test 1 " + now + " " + now + " J10 AC]]] +h :B")
	f.send("AC N joe 1 " + now + " joe host.b.test +i B]AAAB ACAAA :plain user")
	f.send("AC N boss 1 " + now + " boss host.b.test +io B]AAAB ACAAB :an operator")
	f.send("AC EB")
	for {
		pl := f.read()
		if pl.Token == "N" {
			f.nums[pl.Params[0]] = pl.Params[len(pl.Params)-2]
		}
		if pl.Token == "EB" {
			break
		}
	}
	waitFor(t, "the peer linked", func() bool { return burstDone(hub) })
	return f
}

func glineCount(s *Server) int {
	n := 0
	s.locked(func() bool { n = len(s.glines); return true })
	return n
}

// sync makes the hub answer a PING, so that everything sent before it has
// been handled.
func (f *fakeServices) sync() {
	f.t.Helper()
	f.send("AC G :sync")
	f.expect("Z")
}

func TestP10GlineAuthorization(t *testing.T) {
	a := hubServer(t, withOpers())
	oper := users(t, a, "Opal")[0]
	oper.oper()
	f := linkPeer(t, a)

	// A plain remote user may neither add nor remove G-lines.
	f.send("ACAAA GL * +*@203.0.113.0/24 3600 :from a plain user")
	f.sync()
	if n := glineCount(a); n != 0 {
		t.Fatalf("a plain user's G-line was accepted (%d)", n)
	}
	oper.expectWhere("NOTICE", func(m irc.Message) bool { return strings.Contains(m.Params[1], "Refused GL from joe on irc.b.test") })

	// A server may (network G-lines between linked servers).
	f.send("AC GL * +*@198.51.100.0/24 3600 :set by server B")
	f.sync()
	if n := glineCount(a); n != 1 {
		t.Fatalf("a linked server's G-line was refused (%d)", n)
	}
	f.send("ACAAA GL * -*@198.51.100.0/24")
	f.sync()
	if n := glineCount(a); n != 1 {
		t.Fatal("a plain user removed a G-line")
	}

	// An operator on the other server may.
	f.send("ACAAB GL * -*@198.51.100.0/24")
	f.sync()
	if n := glineCount(a); n != 0 {
		t.Fatal("a remote operator could not remove a G-line")
	}
	f.send("ACAAB GL * +*@192.0.2.0/24 3600 :set by an operator")
	f.sync()
	if n := glineCount(a); n != 1 {
		t.Fatal("a remote operator could not add a G-line")
	}

	// A local operator's G-line still reaches linked servers.
	oper.send("GLINE +*@233.252.0.0/24 1h :local")
	if pl := f.expect("GL"); pl.Source != "AB" || pl.Params[1] != "+*@233.252.0.0/24" {
		t.Errorf("GL out = %+v", pl)
	}
}

func TestP10PrivilegedCommands(t *testing.T) {
	a := hubServer(t, withOpers())
	u := users(t, a, "Victim", "Opal")
	victim, oper := u[0], u[1]
	oper.oper()
	victim.send("MODE Victim +w")
	victim.expect("MODE")
	joinAll("#c", victim)
	f := linkPeer(t, a)
	vnum := f.nums["Victim"]

	// None of these from a plain remote user may have an effect.
	for _, line := range []string{
		"ACAAA AC " + vnum + " admin",          // spoofing a login
		"ACAAA D " + vnum + " :host!joe (bye)", // killing
		"ACAAA O $*.test :fake global notice",  // server-wide notice
		"ACAAA WA :fake wallops",
		"ACAAA OM #c +o ACAAA",
		"ACAAA CM #c o",
		"ACAAA SQ irc.b.test 0 :x",
	} {
		f.send(line)
	}
	f.sync()
	victim.none("NOTICE")
	victim.none("WALLOPS")
	victim.none("KILL")
	a.locked(func() bool {
		v := a.clientLocked("Victim")
		if v == nil || v.account != "" {
			t.Errorf("Victim = %+v", v)
		}
		ch := a.channelLocked("#c")
		if joe := a.clientLocked("joe"); ch != nil && joe != nil && ch.members[joe] != nil {
			t.Error("joe got into #c")
		}
		if !ch.members[v].op {
			t.Error("CM from a plain user deopped Victim")
		}
		if len(a.servers) != 1 {
			t.Error("SQ from a plain user removed a server")
		}
		return true
	})

	// Accounts come only from services, not from an ordinary server.
	f.send("AC AC " + vnum + " admin")
	f.sync()
	if a.locked(func() bool { return a.clientLocked("Victim").account != "" }) {
		t.Error("a non-services server set an account")
	}

	// A remote operator's wallops and kills are fine.
	f.send("ACAAB WA :real wallops")
	if w := victim.expect("WALLOPS"); w.Source != "boss!boss@host.b.test" {
		t.Errorf("WALLOPS = %+v", w)
	}
	f.send("ACAAB D " + vnum + " :host.b.test!boss (go)")
	if e := victim.expect("ERROR"); !strings.Contains(e.Params[0], "Killed (boss (go))") {
		t.Errorf("ERROR = %q", e.Params[0])
	}
}
