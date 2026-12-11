package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/lindb88/GhostIRCd/internal/irc"
	"github.com/lindb88/GhostIRCd/internal/p10"
)

func queued(l *link) []string {
	l.sendMu.Lock()
	defer l.sendMu.Unlock()
	var out []string
	for _, b := range l.queue {
		out = append(out, string(b))
	}
	return out
}

// send never cuts a line: one that is too long is not sent at all.
func TestSendRefusesOversizeLines(t *testing.T) {
	s, l := fuzzNetwork(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	l.sendMu.Lock()
	l.queue, l.queued = nil, 0 // drop what setting up the network queued
	l.sendMu.Unlock()
	fits := "AB P ACAAA :" + strings.Repeat("x", maxP10Line-len("AB P ACAAA :"))
	l.send(fits)
	l.send(fits + "y")
	q := queued(l)
	if len(q) != 1 || q[0] != fits+"\r\n" || len(q[0]) != maxP10Line+2 {
		t.Fatalf("queued %d lines (want only the 510-byte one)", len(q))
	}
}

func TestP10tShortensOnlyFreeText(t *testing.T) {
	s, _ := fuzzNetwork(t)
	text := strings.Repeat("a", 600)
	line := s.p10t("ABAAA", "P", "#chan", text)
	if len(line) != maxP10Line || !strings.HasPrefix(line, "ABAAA P #chan :aaa") {
		t.Errorf("line is %d bytes: %.30q", len(line), line)
	}
	// Never splits a UTF-8 character.
	line = s.p10t("ABAAA", "O", "#chan", strings.Repeat("é", 400))
	if len(line) > maxP10Line || !utf8.ValidString(line) {
		t.Errorf("%d bytes, valid UTF-8: %v", len(line), utf8.ValidString(line))
	}
	// A line whose structure alone is too long is left as is (send
	// refuses it), not cut.
	long := strings.Repeat("c", 600)
	if line := s.p10t("AB", "P", long, "x"); !strings.Contains(line, long) {
		t.Error("structure was cut")
	}
	// The caller's parameters are not changed.
	params := []string{"#c", text}
	s.p10t("AB", "P", params...)
	if params[1] != text {
		t.Error("p10t changed its caller's slice")
	}
}

func TestModeLinesSplit(t *testing.T) {
	s, _ := fuzzNetwork(t)
	ch := "#" + strings.Repeat("m", channelLen-1)
	var changes []modeChange
	for i := 0; i < maxModeParams; i++ {
		changes = append(changes, modeChange{true, 'b', fmt.Sprintf("*!*@%d%s", i, strings.Repeat("h", maxBanLen-6))})
	}
	changes = append(changes, modeChange{true, 'o', "ABAAA"}, modeChange{add: false, mode: 'n'})
	lines := s.modeLines("ABAAA", ch, "1700000000", changes)
	if len(lines) < 2 {
		t.Fatalf("%d lines", len(lines))
	}
	var got []string
	for _, l := range lines {
		if len(l) > maxP10Line {
			t.Errorf("a %d-byte line", len(l))
		}
		pl, _ := p10.Parse(l)
		if pl.Params[0] != ch || pl.Params[len(pl.Params)-1] != "1700000000" {
			t.Errorf("incomplete line: %.60q", l)
		}
		got = append(got, pl.Params[1:len(pl.Params)-1]...)
	}
	// Every change and its parameter arrives, in order.
	var want []string
	for _, c := range changes {
		if c.arg != "" {
			want = append(want, c.arg)
		}
	}
	var gotArgs []string
	for _, g := range got {
		if !strings.HasPrefix(g, "+") && !strings.HasPrefix(g, "-") {
			gotArgs = append(gotArgs, g)
		}
	}
	if strings.Join(gotArgs, " ") != strings.Join(want, " ") {
		t.Errorf("parameters %v, want %v", gotArgs, want)
	}
}

// A MODE that fits the client's line can be too long as P10 (numerics,
// token, TS): it goes out as several complete M lines.
func TestLocalModeSplitForLinks(t *testing.T) {
	a := hubServer(t, nil)
	op := users(t, a, "Op")[0]
	ch := "#" + strings.Repeat("s", channelLen-1)
	op.send("JOIN " + ch)
	op.expect(irc.RPL_ENDOFNAMES)
	f := linkServices(t, a)
	var masks []string
	for i := 0; i < maxModeParams; i++ {
		masks = append(masks, fmt.Sprintf("*!*@%d%s", i, strings.Repeat("h", 43)))
	}
	cmd := "MODE " + ch + " +bbbbbb " + strings.Join(masks, " ")
	if len(cmd) > maxBodyBytes-2 {
		t.Fatalf("client line is %d bytes", len(cmd))
	}
	op.send(cmd)
	var got []string
	for len(got) < len(masks) {
		pl := f.expect("M")
		raw := p10.Format(pl.Source, pl.Token, false, pl.Params...)
		if len(raw) > maxP10Line {
			t.Errorf("an M line of %d bytes", len(raw))
		}
		for _, prm := range pl.Params[2:] {
			if strings.HasPrefix(prm, "*!*@") {
				got = append(got, prm)
			}
		}
	}
	if strings.Join(got, " ") != strings.Join(masks, " ") {
		t.Errorf("bans %v", got)
	}
}

// Messages at the client's limit become P10 lines a few bytes longer
// (NOTICE → O, a short nick → a numeric): their text is shortened, the
// target never.
func TestMessagesAtTheLimit(t *testing.T) {
	a := hubServer(t, nil)
	alice := users(t, a, "Alice")[0]
	joinAll("#m", alice)
	f := linkServices(t, a)
	f.send("]]AAA J #m " + itoa(int(time.Now().Unix())))
	alice.expect("JOIN")

	for _, tc := range []struct{ prefix, token, target string }{
		{"NOTICE #m :", "O", "#m"},
		{"PRIVMSG Q :", "P", "]]AAA"},
		{"NOTICE @#m :", "WC", "#m"},
	} {
		text := strings.Repeat("t", maxBodyBytes-2-len(tc.prefix))
		if tc.token == "WC" {
			alice.send("MODE #m +o Q")
		}
		alice.send(tc.prefix + text)
		pl := f.expect(tc.token)
		raw := p10.Format(pl.Source, pl.Token, true, pl.Params...)
		if len(raw) > maxP10Line || pl.Params[0] != tc.target || !strings.HasPrefix(text, pl.Params[1]) || len(pl.Params[1]) < len(text)-8 {
			t.Errorf("%s: %d-byte line to %q with %d of %d bytes of text", tc.token, len(raw), pl.Params[0], len(pl.Params[1]), len(text))
		}
	}
}

// Lines from a server are held to P10's 512 bytes, so one relayed to
// another server is passed on byte for byte.
func TestRelayedLinesUnchanged(t *testing.T) {
	a := hubServer(t, nil)
	svc := linkServices(t, a)
	peer := linkPeer(t, a)
	head := "]] B #relay 1 ]]AAA :%"
	var bans []string
	for n := len(head); ; {
		m := fmt.Sprintf("*!*@%02d%s", len(bans), strings.Repeat("r", 60))
		if n+len(m)+1 > maxP10Line {
			break
		}
		bans = append(bans, m)
		n += len(m) + 1
	}
	line := head + strings.Join(bans, " ")
	line += strings.Repeat("z", maxP10Line-len(line)) // the last ban is padded to exactly 510
	svc.send(line)
	for {
		peer.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		raw, err := peer.r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(raw, " B #relay ") {
			if strings.TrimRight(raw, "\r\n") != line {
				t.Errorf("relayed as %d bytes, sent %d", len(strings.TrimRight(raw, "\r\n")), len(line))
			}
			break
		}
	}
}

func TestLinkLineOverLimitWithBareLF(t *testing.T) {
	a := hubServer(t, nil)
	f := linkServices(t, a)
	// 511 bytes of content: within 512 only because the line end is a
	// bare LF; still more than P10 allows.
	f.conn.Write([]byte("]] G :" + strings.Repeat("x", maxP10Line+1-len("]] G :")) + "\n"))
	if !f.closed() {
		t.Fatal("not closed")
	}
}

func TestLongMasksAndAccountsRefused(t *testing.T) {
	a := hubServer(t, withOpers())
	op := users(t, a, "Opal")[0]
	op.oper()
	op.send("GLINE +*@" + strings.Repeat("g", maxGlineMask) + " 1h :too long")
	if n := op.expect("NOTICE"); !strings.Contains(n.Params[1], "longer than") {
		t.Errorf("notice = %q", n.Params[1])
	}
	f := linkServices(t, a)
	f.send("]] AC " + f.nums["Opal"] + " " + strings.Repeat("a", maxAccountLen+1))
	f.sync2()
	if a.locked(func() bool { return a.clientLocked("Opal").account != "" }) {
		t.Error("an over-long account was set")
	}
}
