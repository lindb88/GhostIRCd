package server

import (
	"net"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

// Target change limits, as in ircu and on QuakeNet. Messaging, joining or
// inviting a nick or channel not among your last maxRecentTargets uses a
// target. You start with startTargets free ones and earn one every
// targetDelay, up to maxRecentTargets. Out of targets, the command is
// refused with numeric 439. Creating a channel costs nothing, and ops and
// voiced users can reach the people in their channel with CPRIVMSG and
// CNOTICE without using targets.
const (
	maxRecentTargets = 20
	startTargets     = 10
	targetDelay      = 120 * time.Second
)

// hostRecord is what the server remembers about one host (an IPv4
// address, or an IPv6 prefix): its connections, recent connection
// attempts, and target limits left over from earlier connections.
// Guarded by Server.mu.
type hostRecord struct {
	conns       int
	attempts    int
	lastAttempt time.Time
	nextTarget  time.Time
}

// hostKey is the key connections are counted and throttled under: the
// IPv4 address, or the IPv6 address cut to cfg.IPv6Prefix bits, since one
// IPv6 user usually has a whole /64.
func (s *Server) hostKey(ip string) string {
	addr := net.ParseIP(ip)
	if addr == nil || addr.To4() != nil || s.cfg.IPv6Prefix >= 128 {
		return ip
	}
	return addr.Mask(net.CIDRMask(s.cfg.IPv6Prefix, 128)).String() + "/" + itoa(s.cfg.IPv6Prefix)
}

// startTargets is a new connection's nextTarget: startTargets free targets,
// unless an earlier connection from the host left fewer.
func (s *Server) startTargets(now time.Time, rec *hostRecord) time.Time {
	t := now.Add(-s.targetDelay * (startTargets - 1))
	if rec.nextTarget.After(t) {
		return rec.nextTarget
	}
	return t
}

// checkTarget reports whether c may send to (or join, or invite) target,
// and records it. free is set for a channel c is creating. On refusal it
// sends 439, unless quiet is set (for NOTICE).
func (c *Client) checkTarget(target string, free, quiet bool) bool {
	delay := c.s.targetDelay
	if delay == 0 || c.oper {
		return true
	}
	key := irc.Fold(target)
	for i, t := range c.targets {
		if t == key {
			copy(c.targets[1:i+1], c.targets[:i]) // move to the front
			c.targets[0] = key
			return true
		}
	}
	if !free {
		now := time.Now()
		if now.Before(c.nextTarget) {
			// A refusal costs two more seconds, unless already far behind.
			if c.nextTarget.Sub(now) < delay+8*time.Second {
				c.nextTarget = c.nextTarget.Add(2 * time.Second)
			}
			if !quiet {
				wait := int((c.nextTarget.Sub(now) + time.Second - 1) / time.Second)
				c.numeric(irc.ERR_TARGETTOOFAST, target, "Target change too fast. Please wait "+itoa(wait)+" seconds.")
			}
			return false
		}
		// Saved-up targets never exceed maxRecentTargets (ircu clamps
		// after adding the delay, which allows one more).
		if floor := now.Add(-delay * (maxRecentTargets - 1)); c.nextTarget.Before(floor) {
			c.nextTarget = floor
		}
		c.nextTarget = c.nextTarget.Add(delay)
	}
	if len(c.targets) < maxRecentTargets {
		c.targets = append(c.targets, "")
	}
	copy(c.targets[1:], c.targets[:len(c.targets)-1])
	c.targets[0] = key
	return true
}

// housekeeping forgets hosts that have nothing left worth remembering.
func (s *Server) housekeeping() {
	defer s.wg.Done()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.quit:
			return
		case now := <-t.C:
			s.mu.Lock()
			s.expireGlinesLocked(now)
			s.expireAttemptsLocked(now)
			for k, r := range s.hosts {
				if r.conns <= 0 && now.Sub(r.lastAttempt) > s.cfg.ThrottlePeriod &&
					!r.nextTarget.After(now.Add(-s.targetDelay*(startTargets-1))) {
					delete(s.hosts, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
