package server

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

// G-lines ban user@host masks from the server. The host may be a wildcard
// host name or IP, or a CIDR range (198.51.100.0/24, 2001:db8::/48). They
// are kept in gline-file, if set, so they survive restarts. Guarded by
// Server.mu.

const maxGlineDuration = 365 * 24 * time.Hour

// maxNetGlineSecs is the longest G-line taken from the network: services
// use very long ones for permanent bans, but the time must still fit.
const maxNetGlineSecs = 50 * 365 * 24 * 60 * 60

// maxGlineMask is the longest G-line mask, so that a GL line always fits
// in P10's 512 bytes with its times and reason.
const maxGlineMask = 200

type gline struct {
	mask    string // user@host, normalized
	user    string
	host    string
	ipnet   *net.IPNet
	reason  string
	setBy   string
	setAt   time.Time
	expires time.Time
}

var errBroadMask = errors.New("mask is too broad")

// parseGlineMask checks and normalizes a mask. A bare host gets "*@".
func parseGlineMask(mask string) (*gline, error) {
	if !strings.Contains(mask, "@") {
		mask = "*@" + mask
	}
	if len(mask) > maxGlineMask {
		return nil, fmt.Errorf("mask is longer than %d characters", maxGlineMask)
	}
	at := strings.LastIndexByte(mask, '@')
	g := &gline{user: mask[:at], host: strings.ToLower(mask[at+1:])}
	if g.user == "" {
		g.user = "*"
	}
	if strings.ContainsAny(g.user+g.host, " !,") || g.host == "" {
		return nil, fmt.Errorf("%q is not a user@host mask", mask)
	}
	if strings.Trim(g.host, "*?.:") == "" {
		return nil, errBroadMask
	}
	if strings.Contains(g.host, "/") {
		_, n, err := net.ParseCIDR(g.host)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR range", g.host)
		}
		ones, bits := n.Mask.Size()
		if (bits == 32 && ones < 16) || (bits == 128 && ones < 32) {
			return nil, errBroadMask
		}
		g.ipnet = n
		g.host = n.String()
	} else if ip := net.ParseIP(g.host); ip != nil {
		g.host = ip.String()
	}
	g.mask = g.user + "@" + g.host
	return g, nil
}

// forceGlineMask builds a G-line from a mask without the breadth check.
func forceGlineMask(mask string) *gline {
	at := strings.LastIndexByte(mask, '@')
	if at < 0 {
		mask, at = "*@"+mask, 1
	}
	g := &gline{mask: mask, user: mask[:at], host: strings.ToLower(mask[at+1:])}
	if _, n, err := net.ParseCIDR(g.host); err == nil {
		g.ipnet = n
	}
	return g
}

func (g *gline) matches(c *Client) bool {
	if !irc.Match(g.user, c.user) && !irc.Match(g.user, strings.TrimPrefix(c.user, "~")) {
		return false
	}
	if g.ipnet != nil {
		ip := net.ParseIP(c.ip)
		return ip != nil && g.ipnet.Contains(ip)
	}
	return irc.Match(g.host, c.realHost) || irc.Match(g.host, c.ip) || irc.Match(g.host, displayIP(c.ip))
}

// glineForLocked returns the G-line that bans c, if any.
func (s *Server) glineForLocked(c *Client) *gline {
	now := time.Now()
	for _, g := range s.glines {
		if now.Before(g.expires) && g.matches(c) {
			return g
		}
	}
	return nil
}

// parseDuration reads "3600", "90s", "30m", "12h", "7d" or "2w".
func parseDuration(s string) (time.Duration, error) {
	var d time.Duration
	var err error
	switch {
	case s == "":
		err = errors.New("no duration")
	case strings.HasSuffix(s, "d") || strings.HasSuffix(s, "w"):
		n, e := strconv.Atoi(s[:len(s)-1])
		unit := 24 * time.Hour
		if s[len(s)-1] == 'w' {
			unit *= 7
		}
		d, err = time.Duration(n)*unit, e
	default:
		if n, e := strconv.Atoi(s); e == nil {
			d = time.Duration(n) * time.Second
		} else {
			d, err = time.ParseDuration(s)
		}
	}
	if err != nil {
		return 0, fmt.Errorf("%q is not a duration (e.g. 3600, 30m, 12h, 7d)", s)
	}
	if d < time.Second || d > maxGlineDuration {
		return 0, fmt.Errorf("duration must be between 1 second and 365 days")
	}
	return d, nil
}

// GLINE                       list the G-lines
// GLINE [+]mask duration :reason   add one
// GLINE -mask                 remove one
func (c *Client) handleGline(m irc.Message) {
	if !c.requireOper() {
		return
	}
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(m.Params) == 0 {
		now := time.Now()
		for _, g := range s.glines {
			if now.Before(g.expires) {
				c.numeric(irc.RPL_GLIST, g.mask, strconv.FormatInt(g.expires.Unix(), 10),
					strconv.FormatInt(g.setAt.Unix(), 10), "+", g.reason+" (set by "+g.setBy+")")
			}
		}
		c.numeric(irc.RPL_ENDOFGLIST, "End of G-line List")
		return
	}

	arg := m.Params[0]
	if strings.HasPrefix(arg, "-") {
		g, err := parseGlineMask(arg[1:])
		if err != nil && !errors.Is(err, errBroadMask) {
			c.notice(c.nick, "*** "+err.Error())
			return
		}
		mask := arg[1:]
		if g != nil {
			mask = g.mask
		}
		for i, old := range s.glines {
			if strings.EqualFold(old.mask, mask) {
				s.glines = append(s.glines[:i], s.glines[i+1:]...)
				s.saveGlinesLocked()
				s.toLinks(nil, s.p10(s.numeric, "GL", "*", "-"+old.mask))
				s.snoticeLocked(fmt.Sprintf("%s removing G-line for %s", c.nick, old.mask))
				s.log.Printf("GLINE: %s removed %s", c.nick, old.mask)
				return
			}
		}
		c.numeric(irc.ERR_NOSUCHGLINE, mask, "No such gline")
		return
	}

	if len(m.Params) < 3 || m.Params[2] == "" {
		c.numeric(irc.ERR_NEEDMOREPARAMS, "GLINE", "Not enough parameters")
		return
	}
	g, err := parseGlineMask(strings.TrimPrefix(arg, "+"))
	if err != nil {
		c.notice(c.nick, fmt.Sprintf("*** Bad G-line mask %s: %v", arg, err))
		return
	}
	d, err := parseDuration(m.Params[1])
	if err != nil {
		c.notice(c.nick, "*** "+err.Error())
		return
	}
	now := time.Now()
	g.reason = truncate(m.Params[2], topicLen)
	g.setBy = c.nick
	g.setAt = now
	g.expires = now.Add(d)

	replaced := false
	for i, old := range s.glines {
		if strings.EqualFold(old.mask, g.mask) {
			s.glines[i] = g
			replaced = true
			break
		}
	}
	if !replaced {
		s.glines = append(s.glines, g)
	}
	s.saveGlinesLocked()
	s.toLinks(nil, s.glineLine(g, now))
	s.snoticeLocked(fmt.Sprintf("%s adding G-line for %s, expiring at %s: %s",
		c.nick, g.mask, g.expires.UTC().Format("2006-01-02 15:04:05 MST"), g.reason))
	s.log.Printf("GLINE: %s added %s for %v: %s", c.nick, g.mask, d, g.reason)

	// Everyone it matches goes now, except operators.
	hit := 0
	for t := range s.clients {
		if t.user != "" && !t.oper && g.matches(t) {
			t.quit("G-lined (" + g.reason + ")")
			hit++
		}
	}
	if hit > 0 {
		s.snoticeLocked(fmt.Sprintf("G-line for %s disconnected %d client(s)", g.mask, hit))
	}
}

// expireGlinesLocked drops G-lines whose time is up.
func (s *Server) expireGlinesLocked(now time.Time) {
	kept := s.glines[:0]
	changed := false
	for _, g := range s.glines {
		if now.Before(g.expires) {
			kept = append(kept, g)
		} else {
			changed = true
			s.snoticeLocked("G-line for " + g.mask + " expired")
		}
	}
	s.glines = kept
	if changed {
		s.saveGlinesLocked()
	}
}

// The file has one G-line per line: mask expires set-at set-by :reason
// (times as Unix seconds).

func (s *Server) loadGlines() error {
	path := s.cfg.GlineFile
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	now := time.Now()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		head, reason, _ := strings.Cut(line, " :")
		f := strings.Fields(head)
		if len(f) != 4 {
			return fmt.Errorf("%s:%d: bad G-line", path, n)
		}
		g, err := parseGlineMask(f[0])
		if errors.Is(err, errBroadMask) {
			// Taken from the network while running (see inGlineLocked), so
			// it is taken from the file too.
			g, err = forceGlineMask(f[0]), nil
		}
		exp, err2 := strconv.ParseInt(f[1], 10, 64)
		set, err3 := strconv.ParseInt(f[2], 10, 64)
		if err != nil || err2 != nil || err3 != nil {
			return fmt.Errorf("%s:%d: bad G-line", path, n)
		}
		g.expires, g.setAt, g.setBy, g.reason = time.Unix(exp, 0), time.Unix(set, 0), f[3], reason
		if now.Before(g.expires) {
			s.glines = append(s.glines, g)
		}
	}
	return sc.Err()
}

// saveGlinesLocked writes the G-lines to gline-file, replacing it in one
// step so a crash never leaves half a file.
func (s *Server) saveGlinesLocked() {
	path := s.cfg.GlineFile
	if path == "" {
		return
	}
	var b strings.Builder
	b.WriteString("# GhostIRCd G-lines: mask expires set-at set-by :reason\n")
	for _, g := range s.glines {
		fmt.Fprintf(&b, "%s %d %d %s :%s\n", g.mask, g.expires.Unix(), g.setAt.Unix(), g.setBy, g.reason)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".glines-*")
	if err == nil {
		_, err = tmp.WriteString(b.String())
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(tmp.Name(), path)
		}
		if err != nil {
			os.Remove(tmp.Name())
		}
	}
	if err != nil {
		s.log.Printf("saving G-lines to %s: %v", path, err)
		s.snoticeLocked("Could not save G-lines: " + err.Error())
	}
}
