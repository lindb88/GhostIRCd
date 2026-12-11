package server

import (
	"errors"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
)

// isOpen reports whether the server kept conn open (a pending link waits
// silently for PASS/SERVER) rather than closing it at once.
func isOpen(t *testing.T, conn net.Conn) bool {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, err := conn.Read(make([]byte, 1))
	return errors.Is(err, os.ErrDeadlineExceeded)
}

func pending(s *Server) int {
	n := 0
	s.locked(func() bool { n = s.pendingLinks; return true })
	return n
}

func limitHub(t *testing.T, total, perHost int, edit func(*config.Config)) *Server {
	return newTestServer(t, func(c *config.Config) {
		c.ServerName = "irc.a.test"
		c.Numeric = 1
		c.ServerListeners = []config.Listener{{Address: "127.0.0.1:0"}}
		c.Links = []config.Link{{Name: "services.test", Password: linkPass}}
		c.Uworld = []string{"services.test"}
		if edit != nil {
			edit(c)
		}
	}, func(s *Server) {
		s.floodLag = 0
		s.maxPendingLinks, s.maxPendingPerHost = total, perHost
	})
}

func dialServer(t *testing.T, s *Server) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", s.ServerAddrs()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestPendingLinkLimit(t *testing.T) {
	s := limitHub(t, 3, 10, nil)
	var held []net.Conn
	for i := 0; i < 3; i++ {
		c := dialServer(t, s)
		if !isOpen(t, c) {
			t.Fatalf("connection %d below the limit was refused", i)
		}
		held = append(held, c)
	}
	if over := dialServer(t, s); isOpen(t, over) {
		t.Fatal("a connection above the limit was kept")
	}
	if n := pending(s); n != 3 {
		t.Fatalf("pending = %d, want 3", n)
	}

	// A disconnect gives the place back.
	held[0].Close()
	waitFor(t, "the slot to be released", func() bool { return pending(s) == 2 })
	if c := dialServer(t, s); !isOpen(t, c) {
		t.Fatal("refused after a slot was released")
	}

	// A failed handshake gives it back too.
	held[1].Write([]byte("PASS :wrong-password\r\nSERVER services.test 1 1 1 J10 ]]]]] +s :x\r\n"))
	waitFor(t, "the failed handshake's slot", func() bool { return pending(s) == 2 })
}

func TestPendingLinkReleasedOnSuccess(t *testing.T) {
	s := limitHub(t, 1, 1, nil)
	linkServices(t, s)
	if n := pending(s); n != 0 {
		t.Fatalf("pending = %d after the link was made", n)
	}
	// The linked server no longer counts: another may start.
	if c := dialServer(t, s); !isOpen(t, c) {
		t.Fatal("refused while the only pending slot belongs to a finished link")
	}
}

func TestPendingLinkPerHost(t *testing.T) {
	s := limitHub(t, 10, 2, nil)
	for i := 0; i < 2; i++ {
		if c := dialServer(t, s); !isOpen(t, c) {
			t.Fatalf("connection %d refused", i)
		}
	}
	if c := dialServer(t, s); isOpen(t, c) {
		t.Fatal("a third connection from one host was kept")
	}
}

func TestPendingLinkUnknownAddress(t *testing.T) {
	s := limitHub(t, 10, 10, func(c *config.Config) { c.Links[0].Hosts = []string{"192.0.2.1"} })
	if c := dialServer(t, s); isOpen(t, c) {
		t.Fatal("kept a connection from an address no link block allows")
	}
	if n := pending(s); n != 0 {
		t.Fatalf("pending = %d", n)
	}
}

func TestPendingLinkConcurrent(t *testing.T) {
	const limit = 5
	s := limitHub(t, limit, 100, nil)
	stop := make(chan struct{})
	maxSeen := 0
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if n := pending(s); n > maxSeen {
				maxSeen = n
			}
			time.Sleep(time.Millisecond)
		}
	}()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", s.ServerAddrs()[0].String())
			if err == nil {
				mu.Lock()
				conns = append(conns, c)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	time.Sleep(200 * time.Millisecond)
	close(stop)
	if n := pending(s); n > limit || maxSeen > limit {
		t.Errorf("pending reached %d (now %d), limit %d", maxSeen, n, limit)
	}
	for _, c := range conns {
		c.Close()
	}
	waitFor(t, "every slot to be released", func() bool { return pending(s) == 0 })
}

// TestPendingLinkNoGoroutineLeak opens and drops many server connections
// and checks that their goroutines all end.
func TestPendingLinkNoGoroutineLeak(t *testing.T) {
	s := limitHub(t, 8, 8, nil)
	time.Sleep(100 * time.Millisecond)
	before := runtime.NumGoroutine()
	for round := 0; round < 5; round++ {
		var cs []net.Conn
		for i := 0; i < 12; i++ {
			c, err := net.Dial("tcp", s.ServerAddrs()[0].String())
			if err != nil {
				t.Fatal(err)
			}
			cs = append(cs, c)
		}
		time.Sleep(50 * time.Millisecond)
		for i, c := range cs {
			if i%2 == 0 {
				c.Write([]byte("NICK nope\r\n")) // a failed handshake
			}
			c.Close()
		}
	}
	waitFor(t, "connection goroutines to end", func() bool {
		return pending(s) == 0 && runtime.NumGoroutine() <= before+2
	})
}
