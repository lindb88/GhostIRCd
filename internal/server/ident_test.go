package server

import (
	"bufio"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/irc"
)

// fakeIdent answers ident queries on 127.0.0.1 with the query followed by
// *answer (": USERID : UNIX : alice", say); an empty answer closes the
// connection without a reply.
func fakeIdent(t *testing.T, answer *atomic.Value) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				q, _ := bufio.NewReader(c).ReadString('\n')
				if a := answer.Load().(string); a != "" {
					c.Write([]byte(strings.TrimSpace(q) + " " + a + "\r\n"))
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func whoisUser(t *testing.T, c *testClient, nick string) string {
	t.Helper()
	c.send("WHOIS " + nick)
	return c.expect(irc.RPL_WHOISUSER).Params[2]
}

func TestIdent(t *testing.T) {
	var answer atomic.Value
	answer.Store("")
	port := fakeIdent(t, &answer)
	s := newTestServer(t, func(c *config.Config) { c.Ident = true }, func(s *Server) {
		s.floodLag = 0
		s.identPort = port
	})

	tests := []struct {
		answer string
		user   string
	}{
		{": USERID : UNIX : alice", "alice"},
		{": USERID : UNIX,UTF-8 :  carol ", "carol"},
		{": ERROR : NO-USER", "~nick"},
		{"", "~nick"},                              // closed without a reply
		{": USERID : UNIX : bad user", "~nick"},    // not a valid user name
		{": USERID : UNIX : abcdefghijk", "~nick"}, // too long: not cut to fit
		{": USERID : UNIX : ~alice", "~nick"},      // poses as unconfirmed
		{": USERID : UNIX : al\x01ice", "~nick"},   // control character
		{": WHATEVER : UNIX : alice", "~nick"},     // not a USERID reply
	}
	for i, tt := range tests {
		answer.Store(tt.answer)
		c := dial(t, s.Addrs()[0], false)
		nick := "Id" + itoa(i)
		c.send("NICK "+nick, "USER nick 0 * :Ident Test")
		var notices []string
		c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		for {
			line, err := c.r.ReadString('\n')
			if err != nil {
				t.Fatalf("answer %q: %v (notices %q)", tt.answer, err, notices)
			}
			m, _ := irc.Parse(line)
			if m.Command == "NOTICE" {
				notices = append(notices, m.Params[1])
			}
			if m.Command == irc.RPL_WELCOME {
				break
			}
		}
		c.expectEndOfMOTD()
		if got := whoisUser(t, c, nick); got != tt.user {
			t.Errorf("answer %q: user %q, want %q", tt.answer, got, tt.user)
		}
		want := "*** No ident response"
		if !strings.HasPrefix(tt.user, "~") {
			want = "*** Got ident response"
		}
		if !strings.Contains(strings.Join(notices, "|"), want) {
			t.Errorf("answer %q: notices %q lack %q", tt.answer, notices, want)
		}
	}
}

func TestIdentUnreachable(t *testing.T) {
	// Nothing listens on the port: registration goes on at once.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	s := newTestServer(t, func(c *config.Config) { c.Ident = true }, func(s *Server) {
		s.floodLag = 0
		s.identPort = port
	})
	start := time.Now()
	c := users(t, s, "Noident")[0]
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("registration took %v", d)
	}
	if u := whoisUser(t, c, "Noident"); u != "~noident" {
		t.Errorf("user = %q", u)
	}
}

func TestIdentOff(t *testing.T) {
	var answer atomic.Value
	answer.Store(": USERID : UNIX : alice")
	port := fakeIdent(t, &answer)
	s := newTestServer(t, nil, func(s *Server) { s.floodLag = 0; s.identPort = port })
	c := users(t, s, "Off")[0]
	if u := whoisUser(t, c, "Off"); u != "~off" {
		t.Errorf("user with ident off = %q", u)
	}
}
