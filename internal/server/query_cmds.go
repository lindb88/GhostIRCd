package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

func (c *Client) handleAway(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(m.Params) == 0 || m.Params[0] == "" {
		c.away = ""
		c.numeric(irc.RPL_UNAWAY, "You are no longer marked as being away")
		s.toLinks(nil, s.p10(c.num, "A"))
		s.awayNotifyLocked(c)
		return
	}
	c.away = truncate(m.Params[0], awayLen)
	c.numeric(irc.RPL_NOWAWAY, "You have been marked as being away")
	s.toLinks(nil, s.p10t(c.num, "A", c.away))
	s.awayNotifyLocked(c)
}

func (c *Client) handleIson(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	var on []string
	for _, p := range m.Params {
		for _, nick := range strings.Fields(p) {
			if t := s.clientLocked(nick); t != nil {
				on = append(on, t.nick)
			}
		}
	}
	c.numeric(irc.RPL_ISON, strings.Join(on, " "))
}

func (c *Client) handleUserhost(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	var replies []string
	for i, nick := range m.Params {
		if i >= 5 {
			break
		}
		if t := s.clientLocked(nick); t != nil {
			away, oper := "+", ""
			if t.away != "" {
				away = "-"
			}
			if t.oper {
				oper = "*"
			}
			replies = append(replies, t.nick+oper+"="+away+t.user+"@"+t.host)
		}
	}
	c.numeric(irc.RPL_USERHOST, strings.Join(replies, " "))
}

func (c *Client) handleWhois(m irc.Message) {
	if len(m.Params) == 0 || m.Params[0] == "" {
		c.numeric(irc.ERR_NONICKNAMEGIVEN, "No nickname given")
		return
	}
	nicks := m.Params[0]
	if len(m.Params) > 1 { // WHOIS server nick
		nicks = m.Params[1]
	}
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, nick := range strings.Split(nicks, ",") {
		if i >= maxTargets {
			break
		}
		t := s.clientLocked(nick)
		if t == nil {
			c.numeric(irc.ERR_NOSUCHNICK, nick, "No such nick")
			c.numeric(irc.RPL_ENDOFWHOIS, nick, "End of /WHOIS list.")
			continue
		}
		c.numeric(irc.RPL_WHOISUSER, t.nick, t.user, t.host, "*", t.realname)

		var chans []string
		size := 0
		room := maxBodyBytes - 2 - len(s.cfg.ServerName) - len(c.nick) - len(t.nick) - 12
		for ch := range t.channels {
			if _, on := ch.members[c]; ch.hidden() && !on && t != c && !c.oper {
				continue
			}
			name := ch.prefixFor(t, c) + ch.name
			if size+len(name)+1 > room {
				c.numeric(irc.RPL_WHOISCHANNELS, t.nick, strings.Join(chans, " "))
				chans, size = nil, 0
			}
			chans = append(chans, name)
			size += len(name) + 1
		}
		if len(chans) > 0 {
			c.numeric(irc.RPL_WHOISCHANNELS, t.nick, strings.Join(chans, " "))
		}

		c.numeric(irc.RPL_WHOISSERVER, t.nick, t.serverName(), t.serverDesc())
		if t.oper {
			c.numeric(irc.RPL_WHOISOPERATOR, t.nick, "is an IRC Operator")
		}
		if t.service {
			c.numeric(irc.RPL_WHOISOPERATOR, t.nick, "is a Network Service")
		}
		if t.account != "" {
			c.numeric(irc.RPL_WHOISACCOUNT, t.nick, t.account, "is authed as")
		}
		if (t == c && t.hidden) || c.oper {
			c.numeric(irc.RPL_WHOISACTUALLY, t.nick, t.user+"@"+t.realHost, displayIP(t.ip), "Actual user@host, Actual IP")
		}
		if t.away != "" {
			c.numeric(irc.RPL_AWAY, t.nick, t.away)
		}
		if t.secure {
			c.numeric(irc.RPL_WHOISSECURE, t.nick, "is using a secure connection")
		}
		c.numeric(irc.RPL_WHOISIDLE, t.nick,
			strconv.Itoa(int(time.Since(t.idleSince).Seconds())),
			strconv.FormatInt(t.connected.Unix(), 10),
			"seconds idle, signon time")
		c.numeric(irc.RPL_ENDOFWHOIS, t.nick, "End of /WHOIS list.")
	}
}

// whoQuery is a parsed WHO request, including ircu's WHOX extension
// ("WHO <mask> [flags][%fields[,querytype]]"), which QuakeNet bots use to
// ask for exactly the fields they want.
type whoQuery struct {
	mask      string
	opersOnly bool
	matchOn   string // which fields the mask is matched against (WHOX n u h i s r a)
	whox      bool
	fields    string
	queryType string
}

func parseWho(params []string) whoQuery {
	q := whoQuery{mask: params[0]}
	if q.mask == "0" {
		q.mask = "*"
	}
	if len(params) < 2 {
		return q
	}
	flags, fields, hasX := strings.Cut(params[1], "%")
	q.opersOnly = strings.Contains(flags, "o")
	q.matchOn = strings.Trim(flags, "o")
	if hasX {
		q.whox = true
		fields, q.queryType, _ = strings.Cut(fields, ",")
		if len(q.queryType) > 3 {
			q.queryType = q.queryType[:3]
		}
		q.fields = fields
	}
	return q
}

// matches reports whether t fits the mask. Only users themselves can be
// found by their real host or IP: anything else would undo +x.
func (q whoQuery) matches(t *Client, self bool, server string) bool {
	if q.opersOnly && !t.oper {
		return false
	}
	if q.mask == "*" {
		return true
	}
	on := q.matchOn
	if on == "" {
		on = "nuhsr"
	}
	for _, f := range on {
		var v string
		switch f {
		case 'n':
			v = t.nick
		case 'u':
			v = t.user
		case 'h':
			v = t.host
			if self && irc.Match(q.mask, t.realHost) {
				return true
			}
		case 'i':
			if !self {
				continue
			}
			v = displayIP(t.ip)
		case 's':
			v = t.serverName()
		case 'r':
			v = t.realname
		default:
			continue
		}
		if irc.Match(q.mask, v) {
			return true
		}
	}
	return irc.Match(q.mask, t.prefix())
}

func (c *Client) handleWho(m irc.Message) {
	q := parseWho(m.Params)
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()

	n := 0
	if irc.IsChannel(q.mask) {
		if ch := s.channelLocked(q.mask); ch != nil {
			_, on := ch.members[c]
			if on || !ch.hidden() {
				for t := range ch.members {
					if (!on && t.invisible) || (q.opersOnly && !t.oper) {
						continue
					}
					c.whoReplyLocked(q, ch, t)
					n++
				}
			}
		}
	} else {
		for _, t := range s.nicks {
			if n >= maxWhoReplies {
				break
			}
			if !t.registered || (t.invisible && t != c && !sharesChannelLocked(c, t)) {
				continue
			}
			// Operators can find users by their real host and IP.
			if q.matches(t, t == c || c.oper, s.cfg.ServerName) {
				c.whoReplyLocked(q, nil, t)
				n++
			}
		}
	}
	c.numeric(irc.RPL_ENDOFWHO, q.mask, "End of /WHO list.")
}

func (c *Client) whoReplyLocked(q whoQuery, ch *Channel, t *Client) {
	chanName := "*"
	flags := "H"
	if t.away != "" {
		flags = "G"
	}
	if t.oper {
		flags += "*"
	}
	if ch != nil {
		chanName = ch.name
		flags += ch.prefixFor(t, c)
	}
	if !q.whox {
		c.numeric(irc.RPL_WHOREPLY, chanName, t.user, t.host, t.serverName(), t.nick, flags, strconv.Itoa(t.hops())+" "+t.realname)
		return
	}
	// The fields always come in ircu's order, whatever order they were asked in.
	var out []string
	for _, f := range "tcuihsnfdlaor" {
		if !strings.ContainsRune(q.fields, f) {
			continue
		}
		switch f {
		case 't':
			qt := q.queryType
			if qt == "" {
				qt = "0"
			}
			out = append(out, qt)
		case 'c':
			out = append(out, chanName)
		case 'u':
			out = append(out, t.user)
		case 'i':
			ip := "255.255.255.255" // only shown to the user themselves
			if t == c || c.oper {
				ip = displayIP(t.ip)
			}
			out = append(out, ip)
		case 'h':
			out = append(out, t.host)
		case 's':
			out = append(out, t.serverName())
		case 'n':
			out = append(out, t.nick)
		case 'f':
			out = append(out, flags)
		case 'd':
			out = append(out, strconv.Itoa(t.hops()))
		case 'l':
			out = append(out, strconv.Itoa(int(time.Since(t.idleSince).Seconds())))
		case 'a':
			acct := t.account
			if acct == "" {
				acct = "0"
			}
			out = append(out, acct)
		case 'o':
			out = append(out, "n/a")
		case 'r':
			out = append(out, t.realname)
		}
	}
	// Only the real name can contain spaces, and it comes last, as the
	// trailing parameter.
	c.numeric(irc.RPL_WHOSPCRPL, out...)
}
