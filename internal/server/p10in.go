package server

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
	"github.com/lindb88/GhostIRCd/internal/p10"
)

// origin is where an incoming P10 line comes from: a user or a server.
type origin struct {
	user *Client
	srv  *serverNode
}

// display is the source shown to local clients.
func (o origin) display() string {
	if o.user != nil {
		return o.user.prefix()
	}
	return o.srv.name
}

func (o origin) name() string {
	if o.user != nil {
		return o.user.nick
	}
	return o.srv.name
}

func (o origin) trusted() bool { return o.srv.uworld }

// privileged reports whether o may use a command reserved for operators
// and services: any server (linked servers are trusted, as in ircu), a
// user on a uworld (services) server, or an operator. ircu checks a user's
// rights on the user's own server; GhostIRCd checks again on arrival.
func (o origin) privileged() bool {
	return o.user == nil || o.srv.uworld || o.user.oper
}

// refuseLocked drops a line o was not allowed to send, telling the
// operators (at most once per 10 seconds, so it cannot flood them).
func (s *Server) refuseLocked(o origin, token, why string) {
	now := time.Now()
	if now.Sub(s.lastProtoRefusal) < 10*time.Second {
		s.protoRefusalsSuppressed++
		return
	}
	more := ""
	if s.protoRefusalsSuppressed > 0 {
		more = fmt.Sprintf(" (and %d more since the last notice)", s.protoRefusalsSuppressed)
	}
	text := fmt.Sprintf("Refused %s from %s on %s: %s%s", token, o.name(), o.srv.name, why, more)
	s.log.Print(text)
	s.snoticeLocked(text)
	s.lastProtoRefusal, s.protoRefusalsSuppressed = now, 0
}

// originLocked finds the source of a line from l. A source that is not
// behind l (a "fake direction") is refused.
func (s *Server) originLocked(l *link, src string) (origin, bool) {
	switch len(src) {
	case 2:
		if n := s.servers[src]; n != nil && n.via == l {
			return origin{srv: n}, true
		}
	case 5:
		if c := s.numerics[src]; c != nil && c.server != nil && c.server.via == l {
			return origin{user: c, srv: c.server}, true
		}
	}
	if n := s.serverByNameLocked(src); n != nil && n.via == l {
		return origin{srv: n}, true
	}
	if c := s.nicks[irc.Fold(src)]; c != nil && c.server != nil && c.server.via == l {
		return origin{user: c, srv: c.server}, true
	}
	return origin{}, false
}

// userLocked finds a user by numeric, or by nick for servers that use
// nicks.
func (s *Server) userLocked(ref string) *Client {
	if len(ref) == 5 {
		if c := s.numerics[ref]; c != nil {
			return c
		}
	}
	if c := s.nicks[irc.Fold(ref)]; c != nil && c.registered {
		return c
	}
	return nil
}

// maxAccountLen is the longest account name taken from services (ircu
// uses 12; Atheme allows longer), so that N lines always fit.
const maxAccountLen = 64

// maxRemoteNickLen is the longest nick taken from another server; other
// servers may allow longer nicks than this one (up to 30 here).
const maxRemoteNickLen = 30

// validRemoteUser checks a user from another server: a valid nick, and a
// user name and host that contain nothing that would break the
// nick!user@host form.
func validRemoteUser(nick, user, host string) bool {
	if !irc.ValidNick(nick, maxRemoteNickLen) || user == "" || len(user) > 64 || host == "" || len(host) > hostLen+8 {
		return false
	}
	return !strings.ContainsAny(user, "!@*?,") && !strings.ContainsAny(host, "!@*?,")
}

// param is p[i], or "" if there is no such parameter (also for i < 0, as
// in param(p, len(p)-1) when p is empty).
func param(p []string, i int) string {
	if i >= 0 && i < len(p) {
		return p[i]
	}
	return ""
}

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// dispatchLocked handles one line from a linked server.
func (s *Server) dispatchLocked(l *link, pl p10.Line, raw string) {
	if pl.Token == "ERROR" {
		l.close("ERROR from the other server: " + strings.Join(pl.Params, " "))
		return
	}
	o, ok := s.originLocked(l, pl.Source)
	if !ok {
		return // from someone gone, or a fake direction
	}
	p := pl.Params

	// Authorization (see docs/security.md). Refused lines are dropped,
	// not passed on.
	switch pl.Token {
	case "GL", "D", "SQ", "OM", "CM", "WA":
		if !o.privileged() {
			s.refuseLocked(o, pl.Token, "not an operator or service")
			return
		}
	case "AC":
		// Accounts are set by services, or by a server for its own users
		// (as it already may in N, with +r): that is how GhostIRCd's
		// built-in accounts reach the network.
		if !o.srv.uworld {
			if t := s.userLocked(param(p, 0)); o.user != nil || t == nil || t.server != o.srv {
				s.refuseLocked(o, pl.Token, "accounts may only be set by services or the user's own server")
				return
			}
		}
	case "XR", "XS":
		if o.user != nil {
			s.refuseLocked(o, pl.Token, "account requests come from servers")
			return
		}
		if pl.Token == "XS" && !strings.EqualFold(o.srv.name, s.cfg.AccountServer) {
			s.refuseLocked(o, pl.Token, "account answers come from the account server")
			return
		}
	case "P", "O":
		if len(p) > 0 && strings.HasPrefix(p[0], "$") && !o.privileged() {
			s.refuseLocked(o, pl.Token, "server-wide messages ($mask) need an operator or service")
			return
		}
	}

	// Numeric replies (e.g. 301) relayed to a user.
	if len(pl.Token) == 3 && pl.Token[0] >= '0' && pl.Token[0] <= '9' && len(p) > 0 {
		t := s.userLocked(p[0])
		if t == nil {
			return
		}
		if t.server == nil {
			t.send(irc.Message{Source: o.srv.name, Command: pl.Token, Params: append([]string{t.nick}, p[1:]...)})
		} else if t.server.via != l {
			s.toClientLink(t, raw)
		}
		return
	}

	switch pl.Token {
	case "G": // PING
		l.send(s.p10t(s.numeric, "Z", s.numeric, param(p, 0)))
	case "Z", "EA", "W", "R", "TI", "SE", "DS":
		// PONG, end of burst ack, remote queries: nothing to do.
		if pl.Token == "DS" {
			s.snoticeLocked("DESYNCH from " + o.name() + ": " + param(p, len(p)-1))
		}
	case "EB":
		if o.srv == l.node && !l.gotBurst {
			l.gotBurst = true
			l.send(s.p10(s.numeric, "EA"))
			s.snoticeLocked(fmt.Sprintf("Completed net.burst from %s (%s)", l.node.name,
				time.Since(l.connected).Round(time.Millisecond)))
		}
		s.toLinks(l, raw)
	case "S":
		s.inServerLocked(l, o, p)
	case "SQ":
		s.inSquitLocked(l, o, p, raw)
	case "N":
		if o.user == nil {
			s.inIntroLocked(l, o, p)
		} else {
			s.inNickLocked(l, o, p, raw)
		}
	case "Q":
		if o.user != nil {
			s.removeRemoteUserLocked(o.user, param(p, 0))
			s.toLinks(l, raw)
		}
	case "D":
		s.inKillLocked(l, o, p, raw)
	case "J", "C":
		s.inJoinLocked(l, o, pl.Token == "C", p, raw)
	case "L":
		s.inPartLocked(l, o, p, raw)
	case "K":
		s.inKickLocked(l, o, p, raw)
	case "B":
		s.inBurstLocked(l, o, p, raw)
	case "M", "OM":
		if len(p) < 2 {
			return
		}
		if irc.IsChannel(p[0]) {
			if ch := s.channelLocked(p[0]); ch != nil {
				s.applyRemoteModesLocked(ch, o.display(), p[1], p[2:])
			}
			s.toLinks(l, raw)
		} else {
			s.inUserModeLocked(l, o, p, raw)
		}
	case "CM":
		s.inClearModeLocked(l, o, p, raw)
	case "T":
		s.inTopicLocked(l, o, p, raw)
	case "P", "O":
		s.inMessageLocked(l, o, pl.Token == "O", p, raw)
	case "WC", "WV":
		// WALLCHOPS / WALLVOICES: a notice to a channel's ops (or ops and
		// voices), as Atheme's ChanServ sends.
		if len(p) >= 2 {
			prefix := "@"
			if pl.Token == "WV" {
				prefix = "+"
			}
			s.inMessageLocked(l, o, true, []string{prefix + p[0], p[1]}, raw)
		}
	case "I":
		s.inInviteLocked(l, o, p, raw)
	case "A":
		if o.user != nil {
			o.user.away = truncate(param(p, 0), awayLen)
			s.awayNotifyLocked(o.user)
			s.toLinks(l, raw)
		}
	case "AC":
		s.inAccountLocked(l, o, p, raw)
	case "XR":
		s.inAccountRequestLocked(l, o, p, raw)
	case "XS":
		s.inAccountReplyLocked(l, o, p, raw)
	case "WA":
		line := irc.Message{Source: o.display(), Command: "WALLOPS", Params: []string{param(p, 0)}}.String()
		for c := range s.clients {
			if c.registered && c.wallops {
				c.sendLine(line)
			}
		}
		s.toLinks(l, raw)
	case "GL":
		s.inGlineLocked(l, o, p, raw)
	}
}

// ---- servers ----

// S name hops start linkts J10 NNccc [+flags] :description
func (s *Server) inServerLocked(l *link, o origin, p []string) {
	if o.user != nil {
		return
	}
	if len(p) < 7 || len(p[5]) != 5 || !p10.ValidServerNumeric(p[5][:2]) || !p10.ValidServerName(p[0]) {
		l.close("Protocol error: bad server introduction")
		return
	}
	name, numeric := strings.ToLower(p[0]), p[5][:2]
	if numeric == s.numeric || s.servers[numeric] != nil ||
		name == strings.ToLower(s.cfg.ServerName) || s.serverByNameLocked(name) != nil {
		l.close("Server collision: " + name + " (" + numeric + ")")
		return
	}
	flags := ""
	if len(p) >= 8 && strings.HasPrefix(p[6], "+") {
		flags = p[6]
	}
	n := &serverNode{
		name: name, desc: p[len(p)-1], numeric: numeric, hops: o.srv.hops + 1,
		start: atoi64(p[2]), linkTS: atoi64(p[3]), uplink: o.srv, via: l,
		uworld: s.isUworld(name), service: strings.Contains(flags, "s"),
		ghost: strings.Contains(flags, "G"),
	}
	s.servers[numeric] = n
	s.serverNames[name] = n
	s.snoticeLocked(fmt.Sprintf("Server %s linked behind %s", name, o.srv.name))
	s.toLinks(l, s.serverIntroLine(n))
}

// SQ name ts :reason
func (s *Server) inSquitLocked(l *link, o origin, p []string, raw string) {
	name := param(p, 0)
	if strings.EqualFold(name, s.cfg.ServerName) {
		l.close("SQUIT: " + param(p, len(p)-1))
		return
	}
	n := s.serverByNameLocked(name)
	if n == nil || n.via != l {
		return
	}
	if n == l.node {
		l.close("SQUIT: " + param(p, len(p)-1))
		return
	}
	s.snoticeLocked(fmt.Sprintf("Net break: %s %s (%s)", n.uplinkName(s), n.name, param(p, len(p)-1)))
	s.removeServerLocked(n)
	s.toLinks(l, raw)
}

// ---- users ----

// N nick hops ts user host [+modes [args]] ip numeric :realname
func (s *Server) inIntroLocked(l *link, o origin, p []string) {
	if len(p) < 8 {
		return
	}
	nick, ts, user, host := p[0], atoi64(p[2]), p[3], p[4]
	i := 5
	modes, account := "", ""
	if strings.HasPrefix(p[i], "+") {
		modes = p[i]
		i++
		for _, m := range modes[1:] {
			switch m {
			case 'r', 'h', 'f', 'C':
				if i < len(p)-3 {
					if m == 'r' {
						account, _, _ = strings.Cut(p[i], ":")
						if len(account) > maxAccountLen {
							account = "" // too long to be one; not taken
						}
					}
					i++
				}
			}
		}
	}
	if i+2 != len(p)-1 {
		return
	}
	numeric := p[i+1]
	if !p10.ValidClientNumeric(numeric) || numeric[:2] != o.srv.numeric || s.numerics[numeric] != nil {
		s.refuseLocked(o, "N", "bad or duplicate numeric "+numeric)
		return
	}
	if !validRemoteUser(nick, user, host) {
		// Such a user would break nick!user@host as local clients see it.
		// Refuse it, and have it removed on the other side too.
		s.refuseLocked(o, "N", "invalid nick, user or host for "+numeric)
		l.send(s.p10t(s.numeric, "D", numeric, s.cfg.ServerName+" (Invalid nick, user or host)"))
		return
	}
	if existing := s.nicks[irc.Fold(nick)]; existing != nil {
		if s.collideLocked(existing, ts, user, host, numeric, l) {
			return
		}
	}

	c := s.newRemoteClient(o.srv)
	c.nick, c.num, c.nickTS = nick, numeric, ts
	c.user, c.realHost, c.host = user, host, host
	c.realname = truncate(p[len(p)-1], realnameLen)
	c.account = account
	if ip := p10.DecodeIP(p[i]); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			c.ip = v4.String()
		} else {
			c.ip = ip.String()
		}
	} else {
		c.ip = "0.0.0.0"
	}
	for _, m := range modes {
		switch m {
		case 'i':
			c.invisible = true
		case 'w':
			c.wallops = true
		case 'o':
			c.oper = true
		case 'k':
			c.service = true
		case 'x':
			c.hidden = true
		}
	}
	s.addRemoteUserLocked(c)
	if c.hidden && !s.hideHostLocked(c) {
		c.hidden = true // keep +x; the host stays as it is without a cloak key
	}
	s.toLinks(l, s.introLineLocked(c))
}

// N newnick ts (from a user: a nick change)
func (s *Server) inNickLocked(l *link, o origin, p []string, raw string) {
	c := o.user
	nick, ts := param(p, 0), atoi64(param(p, 1))
	if !irc.ValidNick(nick, maxRemoteNickLen) {
		s.refuseLocked(o, "N", "invalid nick "+nick)
		s.killLocked(c, s.cfg.ServerName, "Invalid nick", nil)
		return
	}
	if ts == 0 {
		ts = time.Now().Unix()
	}
	if existing := s.nicks[irc.Fold(nick)]; existing != nil && existing != c {
		if s.collideLocked(existing, ts, c.user, c.realHost, "", l) {
			s.killLocked(c, s.cfg.ServerName, "Nick collision", nil)
			return
		}
	}
	line := irc.Message{Source: c.prefix(), Command: "NICK", Params: []string{nick}}.String()
	for peer := range s.peersLocked(c) {
		peer.sendLine(line)
	}
	if s.nicks[irc.Fold(c.nick)] == c {
		delete(s.nicks, irc.Fold(c.nick))
	}
	c.nick, c.nickTS = nick, ts
	s.nicks[irc.Fold(nick)] = c
	s.toLinks(l, raw)
}

// D target :path (reason)
func (s *Server) inKillLocked(l *link, o origin, p []string, raw string) {
	t := s.userLocked(param(p, 0))
	if t == nil {
		return
	}
	reason := param(p, 1)
	if i := strings.IndexByte(reason, ' '); i >= 0 && strings.HasPrefix(reason[i+1:], "(") {
		reason = strings.TrimSuffix(strings.TrimPrefix(reason[i+1:], "("), ")")
	}
	msg := "Killed (" + o.name() + " (" + reason + "))"
	s.toLinks(l, raw)
	if t.server == nil {
		t.killedByNetwork = true
		t.send(irc.Message{Source: o.display(), Command: "KILL", Params: []string{t.nick, reason}})
		t.quit(msg)
		return
	}
	s.removeRemoteUserLocked(t, msg)
}

// AC target account [ts [id]], or AC target R|M account / AC target U
func (s *Server) inAccountLocked(l *link, o origin, p []string, raw string) {
	t := s.userLocked(param(p, 0))
	if t == nil || len(p) < 2 {
		return
	}
	account := p[1]
	switch p[1] {
	case "R", "M":
		account = param(p, 2)
	case "U":
		account = ""
	}
	account, _, _ = strings.Cut(account, ":")
	if len(account) > maxAccountLen {
		s.refuseLocked(o, "AC", "account name too long")
		return
	}
	changed := t.account != account
	t.account = account
	if changed {
		s.accountNotifyLocked(t)
	}
	if t.hidden {
		old := t.host
		s.hideHostLocked(t)
		if t.server == nil && t.host != old {
			t.numeric(irc.RPL_HOSTHIDDEN, t.host, "is now your hidden host")
		}
	}
	s.toLinks(l, raw)
}

// M nick modes (a user's own modes)
func (s *Server) inUserModeLocked(l *link, o origin, p []string, raw string) {
	t := s.userLocked(p[0])
	if t == nil || t.server == nil || t.server.via != l {
		return
	}
	add := true
	for _, m := range p[1] {
		switch m {
		case '+':
			add = true
		case '-':
			add = false
		case 'i':
			if t.invisible != add {
				t.invisible = add
				if add {
					s.invisible++
				} else {
					s.invisible--
				}
			}
		case 'w':
			t.wallops = add
		case 'o':
			if t.oper != add {
				t.oper = add
				if add {
					s.operCount++
				} else {
					s.operCount--
				}
			}
		case 'k':
			t.service = add
		case 'x':
			if add && !t.hidden {
				t.hidden = true
				s.hideHostLocked(t)
			}
		}
	}
	s.toLinks(l, raw)
}

// ---- channels ----

// newRemoteChannelLocked makes a channel another server created: with no
// modes of its own, and its creation time.
func (s *Server) newRemoteChannelLocked(name string, ts int64) *Channel {
	ch := newChannel(name)
	ch.noExternal, ch.topicLock = false, false
	if ts > 0 {
		ch.created = time.Unix(ts, 0)
	}
	s.channels[irc.Fold(name)] = ch
	return ch
}

func (s *Server) addMemberLocked(ch *Channel, c *Client, m *member) {
	ch.members[c] = m
	c.channels[ch] = struct{}{}
	s.announceJoinLocked(ch, c, c)
}

// J #chans ts / C #chans ts / J 0
func (s *Server) inJoinLocked(l *link, o origin, create bool, p []string, raw string) {
	c := o.user
	if c == nil || len(p) == 0 {
		return
	}
	if p[0] == "0" {
		for ch := range c.channels {
			ch.broadcast(c.from("PART", ch.name), nil)
			s.partLocked(c, ch)
		}
		s.toLinks(l, raw)
		return
	}
	ts := atoi64(param(p, 1))
	for _, name := range strings.Split(p[0], ",") {
		if !irc.ValidChannel(name, channelLen) {
			continue
		}
		if name[0] != '#' {
			continue // &channels never cross a link
		}
		ch := s.channelLocked(name)
		if ch != nil {
			if _, on := ch.members[c]; on {
				continue
			}
		}
		op := false
		switch {
		case ch == nil:
			ch = s.newRemoteChannelLocked(name, ts)
			op = create
		case create && ts > 0 && ts <= ch.created.Unix():
			op = true
		case create:
			// The channel is older here: no ops for the newcomer.
			l.send(s.p10(s.numeric, "M", ch.name, "-o", c.num, strconv.FormatInt(ch.created.Unix(), 10)))
		}
		s.addMemberLocked(ch, c, &member{op: op})
		if op && len(ch.members) > 1 {
			ch.broadcast(irc.Message{Source: c.server.name, Command: "MODE", Params: []string{ch.name, "+o", c.nick}}, c)
		}
	}
	s.toLinks(l, raw)
}

// L #chans :reason
func (s *Server) inPartLocked(l *link, o origin, p []string, raw string) {
	c := o.user
	if c == nil || len(p) == 0 {
		return
	}
	for _, name := range strings.Split(p[0], ",") {
		ch := s.channelLocked(name)
		if ch == nil || ch.members[c] == nil {
			continue
		}
		msg := c.from("PART", ch.name)
		if r := param(p, 1); r != "" {
			msg.Params = append(msg.Params, r)
		}
		ch.broadcast(msg, nil)
		s.partLocked(c, ch)
	}
	s.toLinks(l, raw)
}

// K #chan target :reason
func (s *Server) inKickLocked(l *link, o origin, p []string, raw string) {
	if len(p) < 2 {
		return
	}
	ch := s.channelLocked(p[0])
	t := s.userLocked(p[1])
	if ch == nil || t == nil || ch.members[t] == nil {
		return
	}
	reason := param(p, 2)
	if reason == "" {
		reason = o.name()
	}
	ch.broadcast(irc.Message{Source: o.display(), Command: "KICK", Params: []string{ch.name, t.nick, reason}}, nil)
	s.partLocked(t, ch)
	s.toLinks(l, raw)
}

// B #chan ts [+modes [args]] [members] [:%bans]
func (s *Server) inBurstLocked(l *link, o origin, p []string, raw string) {
	if len(p) < 2 {
		return
	}
	name, ts := p[0], atoi64(p[1])
	if !irc.ValidChannel(name, channelLen) || name[0] != '#' {
		return
	}
	i := 2
	modes := ""
	var margs []string
	if i < len(p) && strings.HasPrefix(p[i], "+") {
		modes = p[i]
		i++
		for _, m := range modes {
			if (m == 'k' || m == 'l') && i < len(p) {
				margs = append(margs, p[i])
				i++
			}
		}
	}
	var memberList, banList string
	for ; i < len(p); i++ {
		if strings.HasPrefix(p[i], "%") {
			banList = p[i][1:]
		} else {
			memberList = p[i]
		}
	}

	ch := s.channelLocked(name)
	accept := true
	if ch == nil {
		ch = s.newRemoteChannelLocked(name, ts)
	} else if ours := ch.created.Unix(); ts > 0 && ts < ours {
		// Theirs is older: our modes, bans and ops give way.
		var undo []modeChange
		for m, mem := range ch.members {
			if mem.op {
				undo = append(undo, modeChange{false, 'o', m.nick})
			}
			if mem.voice {
				undo = append(undo, modeChange{false, 'v', m.nick})
			}
			mem.op, mem.voice = false, false
		}
		for _, f := range []struct {
			on *bool
			c  byte
		}{{&ch.inviteOnly, 'i'}, {&ch.moderated, 'm'}, {&ch.noExternal, 'n'}, {&ch.private, 'p'}, {&ch.secret, 's'}, {&ch.topicLock, 't'}} {
			if *f.on {
				*f.on = false
				undo = append(undo, modeChange{add: false, mode: f.c})
			}
		}
		if ch.limit > 0 {
			ch.limit = 0
			undo = append(undo, modeChange{add: false, mode: 'l'})
		}
		if ch.key != "" {
			undo = append(undo, modeChange{false, 'k', ch.key})
			ch.key = ""
		}
		for _, b := range ch.bans {
			undo = append(undo, modeChange{false, 'b', b.mask})
		}
		ch.bans = nil
		ch.created = time.Unix(ts, 0)
		s.broadcastModesLocked(ch, s.cfg.ServerName, undo)
	} else if ts > ours {
		accept = false // ours is older: theirs are ignored
	}

	var changes []modeChange
	if accept && modes != "" {
		changes = s.applyModeStringLocked(ch, modes, margs, false)
	}
	status := ""
	for _, ent := range strings.Split(memberList, ",") {
		if ent == "" {
			continue
		}
		num, st, has := strings.Cut(ent, ":")
		if has {
			status = st
		}
		c := s.userLocked(num)
		if c == nil || c.server == nil {
			continue
		}
		if ch.members[c] == nil {
			s.addMemberLocked(ch, c, &member{})
		}
		if !accept {
			continue
		}
		mem := ch.members[c]
		if strings.ContainsAny(status, "o0123456789") && !mem.op {
			mem.op = true
			changes = append(changes, modeChange{true, 'o', c.nick})
		}
		if strings.Contains(status, "v") && !mem.voice {
			mem.voice = true
			changes = append(changes, modeChange{true, 'v', c.nick})
		}
	}
	if accept {
		for _, mask := range strings.Fields(banList) {
			if len(mask) <= maxBanLen && !ch.hasBan(mask) {
				ch.bans = append(ch.bans, ban{mask: mask, setBy: o.srv.name, setAt: time.Now()})
				changes = append(changes, modeChange{true, 'b', mask})
			}
		}
	}
	s.broadcastModesLocked(ch, o.srv.name, changes)
	if len(ch.members) == 0 {
		delete(s.channels, irc.Fold(ch.name))
	}
	s.toLinks(l, raw)
}

func (ch *Channel) hasBan(mask string) bool {
	for _, b := range ch.bans {
		if irc.Equal(b.mask, mask) {
			return true
		}
	}
	return false
}

// applyModeStringLocked applies a channel mode string from another server
// (users as numerics) and returns what changed, users as nicks.
func (s *Server) applyModeStringLocked(ch *Channel, modes string, args []string, minusKeyHasArg bool) []modeChange {
	var changes []modeChange
	next := func() (string, bool) {
		if len(args) == 0 {
			return "", false
		}
		a := args[0]
		args = args[1:]
		return a, true
	}
	add := true
	flag := func(f *bool, m byte) {
		if *f != add {
			*f = add
			changes = append(changes, modeChange{add: add, mode: m})
		}
	}
	for i := 0; i < len(modes); i++ {
		switch m := modes[i]; m {
		case '+':
			add = true
		case '-':
			add = false
		case 'i':
			flag(&ch.inviteOnly, 'i')
		case 'm':
			flag(&ch.moderated, 'm')
		case 'n':
			flag(&ch.noExternal, 'n')
		case 't':
			flag(&ch.topicLock, 't')
		case 's':
			flag(&ch.secret, 's')
		case 'p':
			flag(&ch.private, 'p')
		case 'o', 'v':
			ref, ok := next()
			if !ok {
				continue
			}
			c := s.userLocked(ref)
			if c == nil || ch.members[c] == nil {
				continue
			}
			f := &ch.members[c].op
			if m == 'v' {
				f = &ch.members[c].voice
			}
			if *f != add {
				*f = add
				changes = append(changes, modeChange{add, m, c.nick})
			}
		case 'b':
			mask, ok := next()
			if !ok || len(mask) > maxBanLen {
				continue
			}
			if add && !ch.hasBan(mask) {
				ch.bans = append(ch.bans, ban{mask: mask, setBy: "*", setAt: time.Now()})
				changes = append(changes, modeChange{true, 'b', mask})
			} else if !add {
				for j, b := range ch.bans {
					if irc.Equal(b.mask, mask) {
						ch.bans = append(ch.bans[:j], ch.bans[j+1:]...)
						changes = append(changes, modeChange{false, 'b', b.mask})
						break
					}
				}
			}
		case 'k':
			if add {
				if k, ok := next(); ok && k != ch.key {
					ch.key = k
					changes = append(changes, modeChange{true, 'k', k})
				}
			} else {
				if minusKeyHasArg {
					next()
				}
				if ch.key != "" {
					changes = append(changes, modeChange{false, 'k', ch.key})
					ch.key = ""
				}
			}
		case 'l':
			if add {
				if a, ok := next(); ok {
					if n, err := strconv.Atoi(a); err == nil && n > 0 && n != ch.limit {
						ch.limit = n
						changes = append(changes, modeChange{true, 'l', a})
					}
				}
			} else if ch.limit > 0 {
				ch.limit = 0
				changes = append(changes, modeChange{add: false, mode: 'l'})
			}
		}
	}
	return changes
}

func (s *Server) applyRemoteModesLocked(ch *Channel, source, modes string, args []string) {
	s.broadcastModesLocked(ch, source, s.applyModeStringLocked(ch, modes, args, true))
}

// broadcastModesLocked shows mode changes to the channel's local members,
// a few per line.
func (s *Server) broadcastModesLocked(ch *Channel, source string, changes []modeChange) {
	for len(changes) > 0 {
		n := min(len(changes), maxModeParams)
		ch.broadcast(irc.Message{Source: source, Command: "MODE", Params: append([]string{ch.name}, formatModes(changes[:n])...)}, nil)
		changes = changes[n:]
	}
}

// CM #chan modes: clear the given modes (ops, voices, bans, flags).
func (s *Server) inClearModeLocked(l *link, o origin, p []string, raw string) {
	if len(p) < 2 {
		return
	}
	ch := s.channelLocked(p[0])
	if ch == nil {
		return
	}
	var changes []modeChange
	for _, m := range p[1] {
		switch m {
		case 'o', 'v':
			for c, mem := range ch.members {
				f := &mem.op
				if m == 'v' {
					f = &mem.voice
				}
				if *f {
					*f = false
					changes = append(changes, modeChange{false, byte(m), c.nick})
				}
			}
		case 'b':
			for _, b := range ch.bans {
				changes = append(changes, modeChange{false, 'b', b.mask})
			}
			ch.bans = nil
		default:
			changes = append(changes, s.applyModeStringLocked(ch, "-"+string(m), nil, false)...)
		}
	}
	s.broadcastModesLocked(ch, o.display(), changes)
	s.toLinks(l, raw)
}

// T #chan [chants topicts] :topic
func (s *Server) inTopicLocked(l *link, o origin, p []string, raw string) {
	if len(p) < 2 {
		return
	}
	ch := s.channelLocked(p[0])
	if ch == nil {
		return
	}
	topic := p[len(p)-1]
	at := time.Now()
	if len(p) >= 4 {
		if ts := atoi64(p[len(p)-2]); ts > 0 {
			if ch.topic != "" && ch.topicAt.Unix() > ts {
				return // ours is newer
			}
			at = time.Unix(ts, 0)
		}
	}
	ch.topic = truncate(topic, topicLen)
	ch.topicBy = o.name()
	ch.topicAt = at
	ch.broadcast(irc.Message{Source: o.display(), Command: "TOPIC", Params: []string{ch.name, ch.topic}}, nil)
	s.toLinks(l, raw)
}

// ---- messages ----

// P/O target :text, where the target is a channel (maybe @#chan or
// +#chan), a user numeric, nick@server, or $mask (every user on the
// servers matching mask, for services' global notices).
func (s *Server) inMessageLocked(l *link, o origin, notice bool, p []string, raw string) {
	if len(p) < 2 {
		return
	}
	command := "PRIVMSG"
	if notice {
		command = "NOTICE"
	}
	target, text := p[0], p[1]

	if strings.HasPrefix(target, "$") {
		if irc.Match(target[1:], s.cfg.ServerName) {
			for c := range s.clients {
				if c.registered {
					c.send(irc.Message{Source: o.display(), Command: command, Params: []string{c.nick, text}})
				}
			}
		}
		s.toLinks(l, raw)
		return
	}

	status := ""
	name := target
	for len(name) > 0 && (name[0] == '@' || name[0] == '+') {
		if name[0] == '@' || status == "" {
			status = name[:1]
		}
		name = name[1:]
	}
	if irc.IsChannel(name) {
		ch := s.channelLocked(name)
		if ch == nil {
			return
		}
		line := irc.Message{Source: o.display(), Command: command, Params: []string{status + ch.name, text}}.String()
		mt := newMsgTags(o.user, nil)
		for m, mem := range ch.members {
			if m.server != nil || (status == "@" && !mem.op) || (status == "+" && !mem.op && !mem.voice) {
				continue
			}
			m.sendTagged(mt.forClient(m), line)
		}
		s.toChannelLinks(ch, l, raw)
		return
	}

	var t *Client
	if nick, server, ok := strings.Cut(target, "@"); ok {
		t = s.userLocked(nick)
		if t != nil && !strings.EqualFold(t.serverName(), server) {
			t = nil
		}
	} else {
		t = s.userLocked(target)
	}
	if t == nil {
		return
	}
	if t.server != nil {
		if t.server.via != l {
			s.toClientLink(t, raw)
		}
		return
	}
	t.sendTagged(newMsgTags(o.user, nil).forClient(t), irc.Message{Source: o.display(), Command: command, Params: []string{t.nick, text}}.String())
	if !notice && t.away != "" && o.user != nil {
		l.send(s.p10t(s.numeric, irc.RPL_AWAY, o.user.num, t.nick, t.away))
	}
}

// I nick #chan [ts]
func (s *Server) inInviteLocked(l *link, o origin, p []string, raw string) {
	if o.user == nil || len(p) < 2 {
		return
	}
	t := s.userLocked(p[0])
	if t == nil {
		return
	}
	if t.server != nil {
		if t.server.via != l {
			s.toClientLink(t, raw)
		}
		return
	}
	if ch := s.channelLocked(p[1]); ch != nil {
		if ch.isOp(o.user) || o.user.service || o.srv.uworld {
			t.invites[ch] = struct{}{}
		}
		s.inviteNotifyLocked(ch, o.user, t)
	}
	t.send(irc.Message{Source: o.display(), Command: "INVITE", Params: []string{t.nick, p[1]}})
}

// GL target [!]+mask expire lastmod [lifetime] :reason, or GL target -mask
func (s *Server) inGlineLocked(l *link, o origin, p []string, raw string) {
	if len(p) < 2 {
		return
	}
	s.toLinks(l, raw)
	if p[0] != "*" && p[0] != s.numeric && !strings.EqualFold(p[0], s.cfg.ServerName) {
		return
	}
	spec := strings.TrimPrefix(p[1], "!")
	if len(spec) < 2 || spec[1] == '$' {
		return // realname ($R) and other special G-lines are not supported
	}
	sign, mask := spec[0], spec[1:]
	g, err := parseGlineMask(mask)
	if err != nil && err != errBroadMask {
		return
	}
	if err == errBroadMask { // (a mask that is too long fails above, before breadth is checked)
		// Broad masks are refused from local operators, but the network
		// (services, other servers) decides for itself.
		g = forceGlineMask(mask)
	}
	switch sign {
	case '-':
		for i, old := range s.glines {
			if strings.EqualFold(old.mask, g.mask) {
				s.glines = append(s.glines[:i], s.glines[i+1:]...)
				s.saveGlinesLocked()
				s.snoticeLocked(fmt.Sprintf("%s removing G-line for %s", o.name(), g.mask))
				break
			}
		}
	case '+':
		secs := atoi64(param(p, 2))
		if secs <= 0 {
			return
		}
		secs = min(secs, maxNetGlineSecs)
		now := time.Now()
		g.reason = truncate(param(p, len(p)-1), topicLen)
		g.setBy = o.name()
		g.setAt = now
		g.expires = now.Add(time.Duration(secs) * time.Second)
		replaced := false
		for i, old := range s.glines {
			if strings.EqualFold(old.mask, g.mask) {
				s.glines[i] = g
				replaced = true
			}
		}
		if !replaced {
			s.glines = append(s.glines, g)
		}
		s.saveGlinesLocked()
		s.snoticeLocked(fmt.Sprintf("%s adding G-line for %s, expiring at %s: %s",
			o.name(), g.mask, g.expires.UTC().Format("2006-01-02 15:04:05 MST"), g.reason))
		for c := range s.clients {
			if c.user != "" && !c.oper && g.matches(c) {
				c.quit("G-lined (" + g.reason + ")")
			}
		}
	}
}
