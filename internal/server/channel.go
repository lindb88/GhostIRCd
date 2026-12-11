package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

// Limits, as on QuakeNet (snircd).
const (
	maxChannels   = 20  // channels one user may be in
	channelLen    = 200 // longest channel name
	topicLen      = 250
	kickLen       = 250
	awayLen       = 160
	keyLen        = 23
	maxBans       = 45
	maxModeParams = 6 // modes with a parameter in one MODE command
	maxTargets    = 4 // targets in one PRIVMSG, NOTICE, KICK or WHOIS
	maxWhoReplies = 500
	maxBanLen     = 250 // longest ban mask, so that one always fits a P10 burst line
)

// All channel state is guarded by Server.mu.

type member struct {
	op, voice bool
}

type ban struct {
	mask  string
	setBy string
	setAt time.Time
}

// Channel is one channel and its modes.
type Channel struct {
	name    string
	created time.Time

	topic   string
	topicBy string
	topicAt time.Time

	members map[*Client]*member

	inviteOnly, moderated, noExternal, topicLock, secret, private bool
	key                                                           string
	limit                                                         int
	bans                                                          []ban
}

func newChannel(name string) *Channel {
	return &Channel{
		name:       name,
		created:    time.Now(),
		members:    make(map[*Client]*member),
		noExternal: true,
		topicLock:  true,
	}
}

// global reports whether the channel is known to the whole network. As in
// ircu, &channels stay on their own server.
func (ch *Channel) global() bool { return ch.name[0] == '#' }

// hidden reports whether the channel is kept from people outside it.
func (ch *Channel) hidden() bool { return ch.secret || ch.private }

func (ch *Channel) isOp(c *Client) bool {
	m := ch.members[c]
	return m != nil && m.op
}

// canSpeak reports whether c may send to the channel: not from outside
// with +n, not without voice when +m, and not while banned, unless voiced.
func (ch *Channel) canSpeak(c *Client) bool {
	m := ch.members[c]
	if m != nil && (m.op || m.voice) {
		return true
	}
	if m == nil && ch.noExternal {
		return false
	}
	if ch.moderated {
		return false
	}
	return !ch.banned(c)
}

func (ch *Channel) banned(c *Client) bool {
	if len(ch.bans) == 0 {
		return false
	}
	// A ban matches the host shown, the real host and the IP, so +x is
	// no way around a ban.
	who := c.nick + "!" + c.user + "@"
	hosts := []string{c.host, c.realHost, displayIP(c.ip)}
	for _, b := range ch.bans {
		for _, h := range hosts {
			if irc.Match(b.mask, who+h) {
				return true
			}
		}
	}
	return false
}

// modes returns the channel's mode string and its parameters; the key is
// only shown when showKey is set (to members).
func (ch *Channel) modes(showKey bool) (string, []string) {
	var b strings.Builder
	var params []string
	b.WriteByte('+')
	for _, f := range []struct {
		on bool
		c  byte
	}{
		{ch.inviteOnly, 'i'}, {ch.moderated, 'm'}, {ch.noExternal, 'n'},
		{ch.private, 'p'}, {ch.secret, 's'}, {ch.topicLock, 't'},
	} {
		if f.on {
			b.WriteByte(f.c)
		}
	}
	// The key comes before the limit: Atheme's P10 burst parser takes the
	// key parameter first whatever the letter order.
	if ch.key != "" {
		b.WriteByte('k')
		if showKey {
			params = append(params, ch.key)
		} else {
			params = append(params, "*")
		}
	}
	if ch.limit > 0 {
		b.WriteByte('l')
		params = append(params, strconv.Itoa(ch.limit))
	}
	return b.String(), params
}

// symbol is the NAMES reply's channel type: '@' secret, '*' private, '=' public.
func (ch *Channel) symbol() string {
	switch {
	case ch.secret:
		return "@"
	case ch.private:
		return "*"
	}
	return "="
}

// statusPrefix is "@" for an op, "+" for a voiced member, else "".
func (ch *Channel) statusPrefix(c *Client) string {
	m := ch.members[c]
	switch {
	case m == nil:
		return ""
	case m.op:
		return "@"
	case m.voice:
		return "+"
	}
	return ""
}

// prefixedNick is a member's nick with its @ or + prefix.
func (ch *Channel) prefixedNick(c *Client) string { return ch.statusPrefix(c) + c.nick }

// broadcast sends m to every member, except skip if it is not nil.
func (ch *Channel) broadcast(m irc.Message, skip *Client) {
	line := m.String()
	for c := range ch.members {
		if c != skip {
			c.sendLine(line)
		}
	}
}

// ---- server-side channel bookkeeping (Server.mu held) ----

func (s *Server) channelLocked(name string) *Channel {
	return s.channels[irc.Fold(name)]
}

func (s *Server) clientLocked(nick string) *Client {
	c := s.nicks[irc.Fold(nick)]
	if c == nil || !c.registered {
		return nil
	}
	return c
}

// partLocked takes c out of ch and removes the channel when it is empty.
func (s *Server) partLocked(c *Client, ch *Channel) {
	delete(ch.members, c)
	delete(c.channels, ch)
	if len(ch.members) == 0 {
		delete(s.channels, irc.Fold(ch.name))
	}
}

// peersLocked is everyone who shares a channel with c, without c.
func (s *Server) peersLocked(c *Client) map[*Client]struct{} {
	peers := make(map[*Client]struct{})
	for ch := range c.channels {
		for m := range ch.members {
			if m != c {
				peers[m] = struct{}{}
			}
		}
	}
	return peers
}

// sharesChannelLocked reports whether a and b are in a common channel.
func sharesChannelLocked(a, b *Client) bool {
	if len(a.channels) > len(b.channels) {
		a, b = b, a
	}
	for ch := range a.channels {
		if _, ok := ch.members[b]; ok {
			return true
		}
	}
	return false
}
