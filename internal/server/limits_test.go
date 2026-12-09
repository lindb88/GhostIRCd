package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/irc"
)

func TestCheckTarget(t *testing.T) {
	s := &Server{targetDelay: targetDelay}
	c := &Client{s: s, nick: "T", wake: make(chan struct{}, 1), done: make(chan struct{})}
	s.cfg = config.Defaults()
	c.nextTarget = s.startTargets(time.Now(), &hostRecord{})

	for i := 0; i < startTargets; i++ {
		if !c.checkTarget(fmt.Sprintf("#c%d", i), false, true) {
			t.Fatalf("target %d refused", i)
		}
	}
	if c.checkTarget("#new", false, true) {
		t.Fatal("target 11 allowed")
	}
	if !c.checkTarget("#C0", false, true) {
		t.Error("a recent target (any case) was refused")
	}
	if !c.checkTarget("#made", true, true) {
		t.Error("a free target (a new channel) was refused")
	}

	// Time passes: one target per targetDelay, never more than the maximum.
	c.nextTarget = time.Now()
	if !c.checkTarget("#later", false, true) || c.checkTarget("#later2", false, true) {
		t.Error("one targetDelay should earn exactly one target")
	}
	c.nextTarget = time.Now().Add(-100 * targetDelay)
	n := 0
	for i := 0; i < 50 && c.checkTarget(fmt.Sprintf("#x%d", i), false, true); i++ {
		n++
	}
	if n != maxRecentTargets {
		t.Errorf("after a long wait got %d targets, want %d", n, maxRecentTargets)
	}
	if len(c.targets) != maxRecentTargets {
		t.Errorf("remembers %d targets", len(c.targets))
	}
}

func TestHostKey(t *testing.T) {
	s := &Server{cfg: config.Defaults()}
	for in, want := range map[string]string{
		"198.51.100.7":         "198.51.100.7",
		"2001:db8:1:2::7":      "2001:db8:1:2::/64",
		"2001:db8:1:2:a:b:c:d": "2001:db8:1:2::/64",
		"::1":                  "::/64",
	} {
		if got := s.hostKey(in); got != want {
			t.Errorf("hostKey(%s) = %s, want %s", in, got, want)
		}
	}
	s.cfg.IPv6Prefix = 128
	if got := s.hostKey("2001:db8::7"); got != "2001:db8::7" {
		t.Errorf("hostKey with /128 = %s", got)
	}
}

func TestTargetLimits(t *testing.T) {
	s := newTestServer(t, nil, func(s *Server) { s.floodLag = 0 })
	u := users(t, s, "Maker", "Tester")
	maker, tester := u[0], u[1]

	var chans []string
	for i := 0; i <= startTargets; i++ {
		chans = append(chans, fmt.Sprintf("#t%d", i))
	}
	maker.send("JOIN " + strings.Join(chans, ",")) // creating channels is free
	for range chans {
		maker.expect(irc.RPL_ENDOFNAMES)
	}
	maker.none(irc.ERR_TARGETTOOFAST)

	tester.send("JOIN " + strings.Join(chans, ","))
	for range chans[:startTargets] {
		tester.expect(irc.RPL_ENDOFNAMES)
	}
	if m := tester.expect(irc.ERR_TARGETTOOFAST); m.Params[1] != chans[startTargets] || !strings.Contains(m.Params[2], "Please wait") {
		t.Errorf("439 = %q", params(m))
	}

	tester.send("PRIVMSG #t0 :a channel I joined is a recent target")
	tester.none(irc.ERR_TARGETTOOFAST)
	tester.send("PRIVMSG Maker :hi")
	tester.expect(irc.ERR_TARGETTOOFAST)
	tester.send("NOTICE Maker :hi")
	tester.none(irc.ERR_TARGETTOOFAST) // refused quietly

	// CPRIVMSG needs voice or ops, then needs no target.
	tester.send("CPRIVMSG Maker #t0 :hello")
	tester.expect(irc.ERR_VOICENEEDED)
	maker.send("MODE #t0 +v Tester")
	tester.expect("MODE")
	tester.send("CPRIVMSG Maker #t0 :hello")
	if m := maker.expectWhere("PRIVMSG", func(m irc.Message) bool { return m.Params[0] == "Maker" }); m.Source != "Tester!~tester@127.0.0.1" || params(m) != "Maker hello" {
		t.Errorf("PRIVMSG = %+v", m)
	}
	tester.send("CPRIVMSG Maker #t1 :x", "CPRIVMSG Nobody #t0 :x")
	tester.expect(irc.ERR_VOICENEEDED)
	tester.expect(irc.ERR_NOSUCHNICK)

	// Reconnecting does not bring the targets back.
	tester.send("QUIT")
	tester.expect("ERROR")
	again := users(t, s, "Tester2")[0]
	again.send("PRIVMSG Maker :back")
	again.expect(irc.ERR_TARGETTOOFAST)
}

func TestThrottle(t *testing.T) {
	s := newTestServer(t, func(c *config.Config) { c.ThrottleCount = 2 }, func(s *Server) {
		s.floodLag = 0
		s.throttleGrace = 0
	})
	for i := 0; i < 2; i++ {
		c := dial(t, s.Addrs()[0], false)
		c.register(fmt.Sprintf("Fast%d", i))
		c.send("QUIT")
		c.expect("ERROR")
	}
	c := dial(t, s.Addrs()[0], false)
	if e := c.expect("ERROR"); !strings.Contains(e.Params[0], "throttled") {
		t.Errorf("ERROR = %q", e.Params[0])
	}
}

func TestNoThrottleRightAfterStart(t *testing.T) {
	s := testServer(t, func(c *config.Config) { c.ThrottleCount = 1 })
	for i := 0; i < 3; i++ {
		c := dial(t, s.Addrs()[0], false)
		c.register(fmt.Sprintf("Early%d", i))
	}
}
