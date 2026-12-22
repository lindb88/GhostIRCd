package server

import (
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
	"github.com/lindb88/GhostIRCd/internal/p10"
)

// The network: other servers reached over P10 links, and their users.
//
// Remote users are Clients with server set and no connection. Lines meant
// for clients (the client protocol) are only ever written to local
// clients: sendLine does nothing for a remote one. Every change is told to
// the other servers separately, as P10 lines, by the code that makes it.
// All of this is guarded by Server.mu.

// serverNode is another server on the network.
type serverNode struct {
	name    string
	desc    string
	numeric string // 2 characters
	hops    int
	start   int64       // its start time, from SERVER/S
	linkTS  int64       // when it linked
	uplink  *serverNode // the server it is linked to; nil if linked to us
	via     *link       // our direct link it is reached through
	uworld  bool        // trusted as services
	service bool        // it said +s (a services server)
	ghost   bool        // it said +G (a GhostIRCd server: XR and XS)
}

func (n *serverNode) uplinkName(s *Server) string {
	if n.uplink == nil {
		return s.cfg.ServerName
	}
	return n.uplink.name
}

func (n *serverNode) uplinkNumeric(s *Server) string {
	if n.uplink == nil {
		return s.numeric
	}
	return n.uplink.numeric
}

// isRemote reports whether c is on another server.
func (c *Client) isRemote() bool { return c.server != nil }

// serverName is the name of the server c is on.
func (c *Client) serverName() string {
	if c.server != nil {
		return c.server.name
	}
	return c.s.cfg.ServerName
}

func (c *Client) serverDesc() string {
	if c.server != nil {
		return c.server.desc
	}
	return c.s.cfg.Description
}

func (c *Client) hops() int {
	if c.server != nil {
		return c.server.hops
	}
	return 0
}

// ---- sending P10 ----

// toLinks sends a P10 line to every linked server, except through skip.
func (s *Server) toLinks(skip *link, line string) {
	for l := range s.links {
		if l != skip && l.linked() {
			l.send(line)
		}
	}
}

// chanToLinks sends a P10 line about ch to every linked server, unless
// ch is a local &channel.
func (s *Server) chanToLinks(ch *Channel, line string) {
	if ch.global() {
		s.toLinks(nil, line)
	}
}

// toChannelLinks sends a P10 line to every link behind which ch has
// members, except skip.
func (s *Server) toChannelLinks(ch *Channel, skip *link, line string) {
	sent := make(map[*link]bool)
	for m := range ch.members {
		if m.server != nil && m.server.via != skip && !sent[m.server.via] {
			sent[m.server.via] = true
			m.server.via.send(line)
		}
	}
}

// toClientLink sends a P10 line toward a remote client.
func (s *Server) toClientLink(c *Client, line string) {
	if c.server != nil {
		c.server.via.send(line)
	}
}

func (s *Server) p10(source, token string, params ...string) string {
	return p10.Format(source, token, false, params...)
}

// p10t is p10 with the last parameter written as trailing. That
// parameter must be free text (a message, reason, topic, description):
// if the line would be longer than P10 allows, only that text is
// shortened, at a UTF-8 boundary. Targets, modes and masks never are.
func (s *Server) p10t(source, token string, params ...string) string {
	line := p10.Format(source, token, true, params...)
	if over := len(line) - maxP10Line; over > 0 && len(params) > 0 {
		text := params[len(params)-1]
		if over > len(text) {
			return line // nothing of the structure is cut; send refuses it
		}
		short := append([]string(nil), params...) // the caller's slice is left alone
		short[len(short)-1] = cutUTF8(text, len(text)-over)
		line = p10.Format(source, token, true, short...)
	}
	return line
}

// cutUTF8 cuts s to at most n bytes without splitting a UTF-8 character.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// modeLines writes channel mode changes (users as numerics) as M lines
// of at most maxP10Line, each complete with its modes, their parameters
// and the channel's TS.
func (s *Server) modeLines(source, channel, ts string, changes []modeChange) []string {
	var lines []string
	for len(changes) > 0 {
		n := 1
		for n < len(changes) {
			params := append([]string{channel}, formatModes(changes[:n+1])...)
			if len(p10.Format(source, "M", false, append(params, ts)...)) > maxP10Line {
				break
			}
			n++
		}
		params := append([]string{channel}, formatModes(changes[:n])...)
		lines = append(lines, p10.Format(source, "M", false, append(params, ts)...))
		changes = changes[n:]
	}
	return lines
}

// noteBadLine logs a line that was not sent, and why, at most once a
// minute. Only its token is logged: the line may hold a password.
func (s *Server) noteBadLine(to, line, why string) {
	now := time.Now().Unix()
	last := s.lastOversizeLog.Load()
	if now-last < 60 || !s.lastOversizeLog.CompareAndSwap(last, now) {
		return
	}
	token := line
	if f := strings.Fields(line); len(f) > 1 {
		token = f[1]
	}
	s.log.Printf("BUG: not sending a %q line to %s: %s", token, to, why)
}

// ---- numerics ----

// allocNumericLocked gives a new local client its numeric.
func (s *Server) allocNumericLocked(c *Client) {
	for i := 0; i < p10.MaxClients; i++ {
		num := s.numeric + p10.Encode(uint64(s.nextClient), 3)
		s.nextClient = (s.nextClient + 1) % p10.MaxClients
		if s.numerics[num] == nil {
			c.num = num
			s.numerics[num] = c
			return
		}
	}
}

// ---- users ----

// introLineLocked is the N line that introduces c to another server.
func (s *Server) introLineLocked(c *Client) string {
	srv, hops := s.numeric, 1
	if c.server != nil {
		srv, hops = c.server.numeric, c.server.hops+1
	}
	params := []string{c.nick, strconv.Itoa(hops), strconv.FormatInt(c.nickTS, 10), c.user, c.realHost}
	modes := "+"
	var modeArgs []string
	if c.invisible {
		modes += "i"
	}
	if c.wallops {
		modes += "w"
	}
	if c.oper {
		modes += "o"
	}
	if c.hidden {
		modes += "x"
	}
	if c.service {
		modes += "k"
	}
	if c.account != "" {
		modes += "r"
		modeArgs = append(modeArgs, c.account)
	}
	if modes != "+" {
		params = append(params, modes)
		params = append(params, modeArgs...)
	}
	params = append(params, p10.EncodeIP(net.ParseIP(c.ip)), c.num, c.realname)
	return s.p10t(srv, "N", params...)
}

// introduceLocked tells the network about a local client that has just
// registered.
func (s *Server) introduceLocked(c *Client) {
	s.toLinks(nil, s.introLineLocked(c))
}

// addRemoteUserLocked adds a user introduced by another server.
func (s *Server) addRemoteUserLocked(c *Client) {
	c.registered = true
	s.nicks[irc.Fold(c.nick)] = c
	s.numerics[c.num] = c
	s.users++
	s.maxUsers = max(s.maxUsers, s.users)
	if c.invisible {
		s.invisible++
	}
	if c.oper {
		s.operCount++
	}
}

// removeRemoteUserLocked takes a remote user off the network, telling the
// local users who share a channel with it.
func (s *Server) removeRemoteUserLocked(c *Client, reason string) {
	quit := irc.Message{Source: c.prefix(), Command: "QUIT", Params: []string{reason}}.String()
	for p := range s.peersLocked(c) {
		p.sendLine(quit)
	}
	for ch := range c.channels {
		s.partLocked(c, ch)
	}
	if s.nicks[irc.Fold(c.nick)] == c {
		delete(s.nicks, irc.Fold(c.nick))
	}
	delete(s.numerics, c.num)
	s.users--
	if c.invisible {
		s.invisible--
	}
	if c.oper {
		s.operCount--
	}
}

// newRemoteClient makes the Client for a user on server node.
func (s *Server) newRemoteClient(node *serverNode) *Client {
	now := time.Now()
	return &Client{
		s:          s,
		server:     node,
		connected:  now,
		idleSince:  now,
		lastActive: now,
		channels:   make(map[*Channel]struct{}),
		invites:    make(map[*Channel]struct{}),
		caps:       make(map[string]bool),
		done:       make(chan struct{}),
		wake:       make(chan struct{}, 1),
	}
}

// killLocked removes any user from the network on an operator's or the
// server's order: a local one is disconnected, a remote one removed here
// and a KILL (D) sent to every server.
func (s *Server) killLocked(t *Client, killer, reason string, skip *link) {
	msg := "Killed (" + killer + " (" + reason + "))"
	if t.server == nil {
		t.killedByNetwork = skip != nil
		t.quit(msg)
		if skip != nil {
			s.toLinks(skip, s.p10t(s.numeric, "D", t.num, s.cfg.ServerName+" ("+reason+")"))
		}
		return
	}
	s.toLinks(skip, s.p10t(s.numeric, "D", t.num, s.cfg.ServerName+" ("+reason+")"))
	s.removeRemoteUserLocked(t, msg)
}

// collideLocked settles a nick collision between an existing user and an
// incoming one (nick, ts, user@host) from link l, by the TS rules: with
// equal times both go; if user@host differ the newer goes; if they are the
// same the older goes (it is most likely a ghost of a reconnect). It
// returns whether the incoming user is to be refused.
func (s *Server) collideLocked(existing *Client, ts int64, user, host, incomingNumeric string, l *link) (refuseIncoming bool) {
	if existing.server == nil && !existing.registered {
		// A local client still registering only holds the nick; as in
		// ircu, it gives way.
		delete(s.nicks, irc.Fold(existing.nick))
		existing.quit("Overridden")
		return false
	}
	sameUH := existing.user == user && strings.EqualFold(existing.realHost, host)
	killExisting, killIncoming := false, false
	switch {
	case ts == existing.nickTS:
		killExisting, killIncoming = true, true
	case sameUH:
		if ts < existing.nickTS {
			killIncoming = true
		} else {
			killExisting = true
		}
	default:
		if ts > existing.nickTS {
			killIncoming = true
		} else {
			killExisting = true
		}
	}
	s.snoticeLocked("Nick collision on " + existing.nick)
	if killIncoming && incomingNumeric != "" {
		l.send(s.p10t(s.numeric, "D", incomingNumeric, s.cfg.ServerName+" (Nick collision)"))
	}
	if killExisting {
		if s.nicks[irc.Fold(existing.nick)] == existing {
			delete(s.nicks, irc.Fold(existing.nick))
		}
		s.killLocked(existing, s.cfg.ServerName, "Nick collision", nil)
	}
	return killIncoming
}

// ---- servers ----

// subtreeLocked lists node and every server behind it.
func (s *Server) subtreeLocked(node *serverNode) []*serverNode {
	out := []*serverNode{node}
	for i := 0; i < len(out); i++ {
		for _, other := range s.servers {
			if other.uplink == out[i] {
				out = append(out, other)
			}
		}
	}
	return out
}

// removeServerLocked takes node and everything behind it off the network:
// its users quit with the two server names, as in every netsplit.
func (s *Server) removeServerLocked(node *serverNode) {
	gone := s.subtreeLocked(node)
	isGone := make(map[*serverNode]bool, len(gone))
	for _, n := range gone {
		isGone[n] = true
	}
	for _, c := range s.numerics {
		if c.server != nil && isGone[c.server] {
			s.removeRemoteUserLocked(c, c.server.uplinkName(s)+" "+c.server.name)
		}
	}
	for _, n := range gone {
		delete(s.servers, n.numeric)
		delete(s.serverNames, strings.ToLower(n.name))
	}
}

// serverByNameLocked finds a server, ourselves excluded, by name.
func (s *Server) serverByNameLocked(name string) *serverNode {
	return s.serverNames[strings.ToLower(name)]
}

func (s *Server) isUworld(name string) bool {
	for _, u := range s.cfg.Uworld {
		if strings.EqualFold(u, name) {
			return true
		}
	}
	return false
}
