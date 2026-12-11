package server

import (
	"bufio"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
	"github.com/lindb88/GhostIRCd/internal/p10"
)

// closed reports whether the peer closed f's connection within a second.
func (f *fakeServices) closed() bool {
	f.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		if _, err := f.r.ReadString('\n'); err != nil {
			return !strings.Contains(err.Error(), "timeout")
		}
	}
}

func TestLinkLineLimit(t *testing.T) {
	a := hubServer(t, nil)
	f := linkServices(t, a)

	// A line of exactly maxLinkLine bytes, CR LF included, is read.
	head := "]] G :"
	f.send(head + strings.Repeat("x", maxLinkLine-len(head)-2))
	if pl := f.expect("Z"); pl.Source != "AB" {
		t.Fatalf("Z = %+v", pl)
	}

	// A line that arrives a byte at a time is read whole.
	for _, b := range []byte("]] G :in-pieces\r\n") {
		f.conn.Write([]byte{b})
		time.Sleep(time.Millisecond)
	}
	if pl := f.expect("Z"); pl.Params[1] != "in-pieces" {
		t.Fatalf("Z = %+v", pl)
	}

	// One byte more and the link is closed.
	f.send(head + strings.Repeat("x", maxLinkLine-len(head)-1))
	if !f.closed() {
		t.Fatal("an overlong line did not close the link")
	}
	waitFor(t, "the link to go", func() bool { return a.locked(func() bool { return len(a.servers) == 0 }) })
}

func TestLinkNoNewline(t *testing.T) {
	a := hubServer(t, nil)
	f := linkServices(t, a)
	f.conn.Write([]byte(strings.Repeat("y", 4*maxLinkLine))) // no line end
	if !f.closed() {
		t.Fatal("data without a line end did not close the link")
	}
}

func TestPendingLinkNoNewline(t *testing.T) {
	s := limitHub(t, 4, 4, nil)
	c := dialServer(t, s)
	c.Write([]byte(strings.Repeat("z", 4*maxLinkLine)))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	for {
		if _, err := c.Read(buf); err != nil {
			if strings.Contains(err.Error(), "timeout") {
				t.Fatal("an unauthenticated connection without line ends was kept open")
			}
			break
		}
	}
	waitFor(t, "the slot to be released", func() bool { return pending(s) == 0 })
}

func TestClientNoNewline(t *testing.T) {
	s := testServer(t, nil)
	c := users(t, s, "Endless")[0]
	go c.conn.Write([]byte(strings.Repeat("w", maxDiscard+2*(maxTagBytes+maxBodyBytes))))
	if e := c.expect("ERROR"); !strings.Contains(e.Params[0], "Input line too long") {
		t.Errorf("ERROR = %q", e.Params[0])
	}
}

// TestBurstLineLength bursts a channel as large as the limits allow and
// checks that every line fits in P10's 512 bytes and nothing is lost.
func TestBurstLineLength(t *testing.T) {
	a := hubServer(t, nil)
	long := "#" + strings.Repeat("c", channelLen-1)
	const n = 40
	cs := make([]*testClient, n)
	for i := range cs {
		cs[i] = users(t, a, fmt.Sprintf("Member%02d", i))[0]
		cs[i].send("JOIN " + long)
		cs[i].expect(irc.RPL_ENDOFNAMES)
	}
	op := cs[0]
	op.send("MODE " + long + " +kl " + strings.Repeat("k", keyLen) + " 99")
	op.expect("MODE")
	for i := 1; i < n; i += 3 {
		op.send(fmt.Sprintf("MODE %s +v %s", long, fmt.Sprintf("Member%02d", i)))
		op.expect("MODE")
	}
	for i := 0; i < maxBans; i++ {
		mask := fmt.Sprintf("*!*@%03d%s", i, strings.Repeat("h", maxBanLen-10))
		op.send(fmt.Sprintf("MODE %s +b %s", long, mask))
		op.expect("MODE")
	}
	op.send("TOPIC " + long + " :" + strings.Repeat("t", topicLen))
	op.expect("TOPIC")

	conn := dialServer(t, a)
	now := itoa(int(time.Now().Unix()))
	conn.Write([]byte("PASS :" + linkPass + "\r\nSERVER services.test 1 " + now + " " + now + " J10 ]]]]] +s :S\r\n"))
	f := &fakeServices{t: t, conn: conn}
	f.r = bufio.NewReader(conn)
	members, bans, lines := map[string]bool{}, 0, 0
	for {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		raw, err := f.r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > maxP10Line+2 {
			t.Errorf("a %d-byte line: %.60s…", len(raw), raw)
		}
		pl, _ := p10.Parse(raw)
		if pl.Token == "B" && pl.Params[0] == long {
			lines++
			for _, prm := range pl.Params[2:] {
				switch {
				case strings.HasPrefix(prm, "%"):
					bans += len(strings.Fields(prm[1:]))
				case strings.HasPrefix(prm, "+"), prm == strings.Repeat("k", keyLen), prm == "99":
				default:
					for _, m := range strings.Split(prm, ",") {
						num, _, _ := strings.Cut(m, ":")
						members[num] = true
					}
				}
			}
		}
		if pl.Token == "EB" {
			break
		}
	}
	if len(members) != n || bans != maxBans || lines < 2 {
		t.Errorf("burst had %d members and %d bans in %d lines; want %d and %d", len(members), bans, lines, n, maxBans)
	}
}
