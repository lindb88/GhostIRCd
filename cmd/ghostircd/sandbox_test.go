//go:build unix

package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/crypt"
	"github.com/lindb88/GhostIRCd/internal/sandbox"
)

// The test binary doubles as the server: run with GHOSTIRCD_RUN_MAIN=1 it
// is ghostircd itself, so the sandbox applies to that process only.
func TestMain(m *testing.M) {
	if os.Getenv("GHOSTIRCD_RUN_MAIN") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// logBuffer collects the server's log and lets the test wait for lines.
type logBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

func (b *logBuffer) waitFor(t *testing.T, s string) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if strings.Contains(b.String(), s) {
			return
		}
	}
	t.Fatalf("log lacks %q:\n%s", s, b.String())
}

type ircConn struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func (c *ircConn) send(lines ...string) {
	for _, l := range lines {
		fmt.Fprintf(c.c, "%s\r\n", l)
	}
}

// expect reads until a line contains s.
func (c *ircConn) expect(s string) string {
	c.t.Helper()
	c.c.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("waiting for %q: %v", s, err)
		}
		if strings.Contains(line, s) {
			return line
		}
	}
}

// TestSandboxedServer runs the real server binary with the sandbox on,
// and checks that it still does what it must: serve clients, rehash, and
// write the G-line file. On OpenBSD it also checks that the sandbox is in
// force: a REHASH that names a MOTD outside the allowed directories fails.
func TestSandboxedServer(t *testing.T) {
	dir := t.TempDir()
	etc, data, other := filepath.Join(dir, "etc"), filepath.Join(dir, "data"), filepath.Join(dir, "other")
	for _, d := range []string{etc, data, other} {
		os.MkdirAll(d, 0o755)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	hash, err := crypt.Hash("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	confPath := filepath.Join(etc, "ghostircd.conf")
	writeConf := func(motd string) {
		conf := strings.Join([]string{
			"name irc.sandbox.test",
			"network SandNet",
			"listen " + addr,
			"motd " + motd,
			"gline-file " + filepath.Join(data, "glines"),
			"resolve-hostnames no",
			"ident no",
			"throttle-count 0",
			"sandbox yes",
			"oper boss password=" + hash + " hosts=*@127.0.0.1",
		}, "\n") + "\n"
		if err := os.WriteFile(confPath, []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(etc, "motd.txt"), []byte("first motd\n"), 0o644)
	os.WriteFile(filepath.Join(other, "motd.txt"), []byte("outside motd\n"), 0o644)
	writeConf(filepath.Join(etc, "motd.txt"))

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logs := &logBuffer{}
	cmd := exec.Command(exe, "-config", confPath)
	cmd.Env = append(os.Environ(), "GHOSTIRCD_RUN_MAIN=1")
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
		}
		if t.Failed() {
			t.Logf("server log:\n%s", logs.String())
		}
	})
	logs.waitFor(t, "started as irc.sandbox.test")
	if sandbox.Supported {
		logs.waitFor(t, "sandbox: "+sandbox.Name+" active")
	}

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := &ircConn{t, conn, bufio.NewReader(conn)}
	c.send("NICK Sandy", "USER sandy 0 * :Sandbox Test")
	c.expect(" 001 ")
	c.expect("first motd")

	// Rehash with an edited MOTD in an allowed directory.
	os.WriteFile(filepath.Join(etc, "motd.txt"), []byte("second motd\n"), 0o644)
	cmd.Process.Signal(syscall.SIGHUP)
	logs.waitFor(t, "reloaded opers")
	c.send("MOTD")
	c.expect("second motd")

	// The G-line file is written by replacing it in its directory.
	c.send("OPER boss s3cret")
	c.expect(" 381 ")
	c.send("GLINE +*@192.0.2.0/24 1h :sandbox test")
	deadline := time.Now().Add(10 * time.Second)
	for {
		b, _ := os.ReadFile(filepath.Join(data, "glines"))
		if strings.Contains(string(b), "192.0.2.0/24") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("G-line file not written: %q", b)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// A MOTD outside the allowed directories: refused under the sandbox.
	writeConf(filepath.Join(other, "motd.txt"))
	cmd.Process.Signal(syscall.SIGHUP)
	if sandbox.Supported {
		logs.waitFor(t, "reload failed")
		c.send("MOTD")
		c.expect("second motd")
	} else {
		deadline := time.Now().Add(10 * time.Second)
		for strings.Count(logs.String(), "reloaded opers") < 2 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		c.send("MOTD")
		c.expect("outside motd")
	}

	// Still serving.
	c.send("PING :alive")
	c.expect("alive")
}
