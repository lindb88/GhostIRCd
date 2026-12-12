//go:build unix

package server

import (
	"syscall"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
)

// closedPort holds a TCP port on 127.0.0.1 that is bound but not
// listening: connections to it are refused at once, and no other socket
// can be given it while the test runs. (Closing a listener and reusing its
// number is not enough: another socket may get that port, and on OpenBSD,
// which hands out ports at random, one did.)
func closedPort(t *testing.T) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	return sa.(*syscall.SockaddrInet4).Port
}

// An ident server that cannot be reached never holds up registration for
// longer than the ident timeout, whether the system refuses the
// connection at once (Linux, usually) or lets it time out (OpenBSD's CI
// VM does).
func TestIdentUnreachable(t *testing.T) {
	port := closedPort(t)
	s := newTestServer(t, func(c *config.Config) { c.Ident = true }, func(s *Server) {
		s.floodLag = 0
		s.identPort = port
		s.identTimeout = time.Second
	})
	start := time.Now()
	c := users(t, s, "Noident")[0]
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("registration took %v with a 1s ident timeout", d)
	}
	if u := whoisUser(t, c, "Noident"); u != "~noident" {
		t.Errorf("user = %q", u)
	}
}
