package server

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
)

// certFP is the SHA-256 fingerprint of a server's TLS certificate file.
func certFP(t *testing.T, s *Server) string {
	t.Helper()
	data, err := os.ReadFile(s.cfg.TLSCert)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

// tlsHub is hubServer with a plain and a TLS server port: ServerAddrs()
// [0] plain, [1] TLS.
func tlsHub(t *testing.T, edit func(*config.Config)) *Server {
	return hubServer(t, func(c *config.Config) {
		c.ServerListeners = append(c.ServerListeners, config.Listener{Address: "127.0.0.1:0", TLS: true})
		if edit != nil {
			edit(c)
		}
	})
}

// tlsLeaf is irc.b.test connecting to addr with the given link settings.
func tlsLeaf(t *testing.T, addr string, edit func(*config.Link)) *Server {
	return newTestServer(t, func(c *config.Config) {
		c.ServerName = "irc.b.test"
		c.Numeric = 2
		l := config.Link{Name: "irc.a.test", Password: linkPass, Address: addr}
		if edit != nil {
			edit(&l)
		}
		c.Links = []config.Link{l}
	}, func(s *Server) { s.floodLag = 0 })
}

// linkFails connects b and waits for the attempt to end without a link,
// returning why it closed on b's side.
func linkFails(t *testing.T, a, b *Server) {
	t.Helper()
	b.connectLink(&b.cfg.Links[0])
	waitFor(t, "the attempt to end", func() bool {
		return b.locked(func() bool { return len(b.links) == 0 && !b.connecting["irc.a.test"] })
	})
	if a.locked(func() bool { return len(a.servers) > 0 }) || b.locked(func() bool { return len(b.servers) > 0 }) {
		t.Fatal("linked anyway")
	}
}

func TestInboundTLSRequiredRefusesPlaintext(t *testing.T) {
	a := tlsHub(t, func(c *config.Config) { c.Links[0].TLS = true })
	conn, err := net.Dial("tcp", a.ServerAddrs()[0].String()) // the plaintext port
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("PASS :" + linkPass + "\r\nSERVER irc.b.test 1 1 1 J10 AC]]] +h :B\r\n"))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(conn)
	refused := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			break
		}
		if strings.HasPrefix(line, "PASS") || strings.HasPrefix(line, "SERVER") {
			t.Errorf("sent %q over plaintext to a server that requires TLS", strings.TrimSpace(line))
		}
		if strings.HasPrefix(line, "ERROR") && strings.Contains(line, "TLS required") {
			refused = true
		}
	}
	if !refused {
		t.Error("not refused with \"TLS required\"")
	}
	if a.locked(func() bool { return len(a.servers) > 0 }) {
		t.Error("linked over plaintext")
	}
}

func TestInboundCertFPImpliesTLS(t *testing.T) {
	a := tlsHub(t, func(c *config.Config) { c.Links[0].CertFP = strings.Repeat("ab", 32) })
	b := tlsLeaf(t, a.ServerAddrs()[0].String(), nil) // plaintext
	linkFails(t, a, b)
}

func TestTLSLinkPinned(t *testing.T) {
	a := tlsHub(t, func(c *config.Config) { c.Links[0].TLS = true })
	b := tlsLeaf(t, a.ServerAddrs()[1].String(), func(l *config.Link) {
		l.TLS = true
		l.CertFP = certFP(t, a)
	})
	if err := b.connectLink(&b.cfg.Links[0]); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a TLS link", func() bool { return burstDone(a) && burstDone(b) })
	if !a.locked(func() bool {
		for l := range a.links {
			return l.tlsOK
		}
		return false
	}) {
		t.Error("the link is not marked as TLS")
	}
}

func TestTLSLinkInboundCertFP(t *testing.T) {
	var b *Server
	a := tlsHub(t, nil)
	b = tlsLeaf(t, a.ServerAddrs()[1].String(), func(l *config.Link) {
		l.TLS = true
		l.CertFP = certFP(t, a)
	})
	// A requires B's own certificate.
	a.mu.Lock()
	a.cfg.Links[0].CertFP = certFP(t, b)
	a.mu.Unlock()
	if err := b.connectLink(&b.cfg.Links[0]); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a link with both certificates pinned", func() bool { return burstDone(a) && burstDone(b) })
}

func TestTLSLinkWrongInboundCertFP(t *testing.T) {
	a := tlsHub(t, func(c *config.Config) { c.Links[0].CertFP = strings.Repeat("cd", 32) })
	b := tlsLeaf(t, a.ServerAddrs()[1].String(), func(l *config.Link) {
		l.TLS = true
		l.CertFP = certFP(t, a)
	})
	linkFails(t, a, b)
}

func TestTLSLinkWrongPinRefused(t *testing.T) {
	a := tlsHub(t, nil)
	b := tlsLeaf(t, a.ServerAddrs()[1].String(), func(l *config.Link) {
		l.TLS = true
		l.CertFP = strings.Repeat("ef", 32) // not A's certificate
	})
	linkFails(t, a, b)
}

func TestTLSLinkUntrustedCertRefused(t *testing.T) {
	// Without certfp, the certificate must be signed by a trusted CA; the
	// test certificate is self-signed.
	a := tlsHub(t, nil)
	b := tlsLeaf(t, a.ServerAddrs()[1].String(), func(l *config.Link) { l.TLS = true })
	linkFails(t, a, b)
}

func TestPlaintextLinkStillWorks(t *testing.T) {
	a := tlsHub(t, nil)
	b := tlsLeaf(t, a.ServerAddrs()[0].String(), nil)
	if err := b.connectLink(&b.cfg.Links[0]); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a plaintext link", func() bool { return burstDone(a) && burstDone(b) })
}

// recorder accepts one connection on a listener and returns every byte
// it received (decrypted, for a TLS listener) within the time given.
func recorder(t *testing.T, ln net.Listener) <-chan []byte {
	t.Helper()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		var all []byte
		buf := make([]byte, 4096)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			n, err := c.Read(buf)
			all = append(all, buf[:n]...)
			if err != nil {
				break
			}
		}
		got <- all
	}()
	return got
}

func noPass(t *testing.T, what string, wire []byte) {
	t.Helper()
	if strings.Contains(string(wire), "PASS") || strings.Contains(string(wire), linkPass) {
		t.Errorf("%s: the link password was sent: %q", what, wire)
	}
}

func TestCertFPImpliesTLSInConfig(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	cfg, err := config.Parse(strings.NewReader("name irc.a.test\nlisten 0.0.0.0:6667\nnumeric 1\n"+
		"link irc.b.test password=secret123 address=127.0.0.1:1 certfp="+fp+"\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Links[0].TLS {
		t.Error("certfp did not turn TLS on")
	}
	if _, err := config.Parse(strings.NewReader("name irc.a.test\nlisten 0.0.0.0:6667\nnumeric 1\n"+
		"link irc.b.test password=secret123 tls=no certfp="+fp+"\n"), ""); err == nil {
		t.Error("tls=no with certfp was accepted")
	}
}

// A pinned link (certfp, TLS not set: as a config built in code would
// be) connecting to a plaintext listener speaks TLS first and never sends
// the password.
func TestOutgoingPinnedNeverSendsPassInPlaintext(t *testing.T) {
	for name, edit := range map[string]func(*config.Link){
		"certfp only": func(l *config.Link) { l.CertFP = strings.Repeat("ab", 32) },
		"tls=yes":     func(l *config.Link) { l.TLS = true },
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		got := recorder(t, ln)
		b := tlsLeaf(t, ln.Addr().String(), edit)
		b.connectLink(&b.cfg.Links[0])
		wire := <-got
		ln.Close()
		if len(wire) < 2 || wire[0] != 0x16 || wire[1] != 0x03 {
			t.Errorf("%s: did not start with a TLS handshake: %q", name, wire)
		}
		noPass(t, name, wire)
	}
}

// Against a real TLS server whose certificate is not the pinned one, the
// handshake fails and nothing (no PASS) is sent; with the right pin, PASS
// arrives, inside TLS.
func TestOutgoingPinnedSendsPassOnlyAfterVerifiedTLS(t *testing.T) {
	hub := tlsHub(t, nil) // only for its certificate
	cert, err := tls.LoadX509KeyPair(hub.cfg.TLSCert, hub.cfg.TLSKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		fp       string
		wantPass bool
	}{
		{"wrong pin", strings.Repeat("cd", 32), false},
		{"right pin", certFP(t, hub), true},
	} {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		got := recorder(t, ln)
		b := tlsLeaf(t, ln.Addr().String(), func(l *config.Link) { l.CertFP = tc.fp })
		b.connectLink(&b.cfg.Links[0])
		wire := <-got
		ln.Close()
		if tc.wantPass {
			if !strings.HasPrefix(string(wire), "PASS :"+linkPass+"\r\n") {
				t.Errorf("%s: expected PASS over TLS, got %q", tc.name, wire)
			}
		} else {
			noPass(t, tc.name, wire)
			if b.locked(func() bool { return len(b.links) > 0 }) {
				waitFor(t, "the failed link to go", func() bool { return b.locked(func() bool { return len(b.links) == 0 }) })
			}
		}
	}
}

// A server whose link block pins a certificate must come over TLS: over
// plaintext it is refused, and we send nothing of our own.
func TestInboundCertFPRefusesPlaintextWithoutPass(t *testing.T) {
	a := tlsHub(t, func(c *config.Config) { c.Links[0].CertFP = strings.Repeat("ab", 32) })
	conn, err := net.Dial("tcp", a.ServerAddrs()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("PASS :" + linkPass + "\r\nSERVER irc.b.test 1 1 1 J10 AC]]] +h :B\r\n"))
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var all []byte
	buf := make([]byte, 1024)
	for {
		n, err := conn.Read(buf)
		all = append(all, buf[:n]...)
		if err != nil {
			break
		}
	}
	noPass(t, "inbound", all)
	if strings.Contains(string(all), "SERVER") || !strings.Contains(string(all), "TLS required") {
		t.Errorf("reply: %q", all)
	}
}
