package server

import (
	"sort"
	"strings"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

// IRCv3 client capabilities (https://ircv3.net/irc/). A client asks for
// them with CAP REQ during or after registration; each changes what the
// server sends that client only.
//
// A client's caps are changed by its own goroutine while holding
// Server.mu, and read by others only while holding it.
var supportedCaps = map[string]bool{
	"account-notify":    true, // ACCOUNT when a user in a shared channel logs in or out
	"account-tag":       true, // the sender's account on its messages
	"batch":             true, // BATCH, for labeled responses
	"labeled-response":  true, // a client's label on the replies to its command
	"message-tags":      true, // msgid and client tags; TAGMSG
	"away-notify":       true, // AWAY when a user in a shared channel goes away or comes back
	"cap-notify":        true, // CAP NEW/DEL (implied by CAP LS 302)
	"chghost":           true, // CHGHOST instead of a quit and rejoin when a host changes
	"echo-message":      true, // your own PRIVMSG and NOTICE sent back to you
	"extended-join":     true, // JOIN with the account and real name
	"invite-notify":     true, // channel ops see INVITEs to their channel
	"multi-prefix":      true, // every status prefix in NAMES and WHO, as @+nick
	"server-time":       true, // a time tag on every line
	"userhost-in-names": true, // nick!user@host in NAMES
}

// accountCaps are offered only on a network with built-in accounts
// (account-server set), with their CAP 302 values.
var accountCaps = map[string]string{
	"sasl":                       saslMechs,
	"draft/account-registration": "before-connect,custom-account-name",
}

// capOffered says whether this server offers the capability.
func (s *Server) capOffered(name string) bool {
	if supportedCaps[name] {
		return true
	}
	_, ok := accountCaps[name]
	return ok && s.accountsAvailable()
}

// capList is the CAP LS answer; with CAP 302, capabilities have values.
func (s *Server) capList(v302 bool) string {
	names := make([]string, 0, len(supportedCaps)+len(accountCaps))
	for name := range supportedCaps {
		names = append(names, name)
	}
	if s.accountsAvailable() {
		for name, value := range accountCaps {
			if v302 {
				name += "=" + value
			}
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return strings.Join(names, " ")
}

// has reports whether c enabled the capability.
func (c *Client) has(capName string) bool { return c.caps[capName] }

// CAP LS [302] | LIST | REQ :caps | END
func (c *Client) handleCap(m irc.Message) {
	target := c.nick
	if target == "" {
		target = "*"
	}
	sub := strings.ToUpper(m.Params[0])
	reply := func(params ...string) {
		c.send(irc.Message{Source: c.s.cfg.ServerName, Command: "CAP", Params: append([]string{target}, params...)})
	}
	s := c.s
	switch sub {
	case "LS":
		if !c.registered {
			c.capNegotiating = true
		}
		v302 := len(m.Params) > 1 && m.Params[1] >= "302"
		if v302 {
			// CAP 302 implies cap-notify.
			s.mu.Lock()
			c.caps["cap-notify"] = true
			s.mu.Unlock()
		}
		reply("LS", s.capList(v302))
	case "LIST":
		var on []string
		for name, enabled := range c.caps {
			if enabled {
				on = append(on, name)
			}
		}
		sort.Strings(on)
		reply("LIST", strings.Join(on, " "))
	case "REQ":
		if !c.registered {
			c.capNegotiating = true
		}
		req := ""
		if len(m.Params) > 1 {
			req = m.Params[1]
		}
		// All or nothing: one unknown capability refuses the request.
		fields := strings.Fields(req)
		for _, f := range fields {
			if !s.capOffered(strings.TrimPrefix(f, "-")) {
				reply("NAK", req)
				return
			}
		}
		if len(fields) == 0 {
			reply("NAK", req)
			return
		}
		s.mu.Lock()
		for _, f := range fields {
			if name, off := strings.CutPrefix(f, "-"); off {
				delete(c.caps, name)
			} else {
				c.caps[f] = true
			}
		}
		s.mu.Unlock()
		reply("ACK", req)
	case "END":
		if !c.registered {
			c.capNegotiating = false
			c.tryRegister()
		}
	default:
		c.numeric(irc.ERR_INVALIDCAPCMD, sub, "Invalid CAP command")
	}
}

// serverTime is the time tag of server-time, in UTC with milliseconds.
func serverTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// ---- helpers for capabilities that change what others see ----

// joinLine is what viewer sees when c joins ch: with extended-join, the
// account (or *) and real name too.
func joinLine(viewer, c *Client, ch *Channel) string {
	if viewer.has("extended-join") {
		account := c.account
		if account == "" {
			account = "*"
		}
		return irc.Message{Source: c.prefix(), Command: "JOIN", Params: []string{ch.name, account, c.realname}}.String()
	}
	return irc.Message{Source: c.prefix(), Command: "JOIN", Params: []string{ch.name}}.String()
}

// announceJoinLocked shows c joining ch to its local members (all but
// skip), and with away-notify tells them if c is away.
func (s *Server) announceJoinLocked(ch *Channel, c, skip *Client) {
	var away string
	if c.away != "" {
		away = irc.Message{Source: c.prefix(), Command: "AWAY", Params: []string{c.away}}.String()
	}
	for m := range ch.members {
		if m == skip {
			continue
		}
		m.sendLine(joinLine(m, c, ch))
		if away != "" && m != c && m.has("away-notify") {
			m.sendLine(away)
		}
	}
}

// notifyPeersLocked sends line to every local user who shares a channel
// with c and has the capability.
func (s *Server) notifyPeersLocked(c *Client, capName, line string) {
	for p := range s.peersLocked(c) {
		if p.has(capName) {
			p.sendLine(line)
		}
	}
}

// awayNotifyLocked tells away-notify clients that c went away or came back.
func (s *Server) awayNotifyLocked(c *Client) {
	m := irc.Message{Source: c.prefix(), Command: "AWAY"}
	if c.away != "" {
		m.Params = []string{c.away}
	}
	s.notifyPeersLocked(c, "away-notify", m.String())
}

// accountNotifyLocked tells account-notify clients (c too) that c logged
// in or out.
func (s *Server) accountNotifyLocked(c *Client) {
	account := c.account
	if account == "" {
		account = "*"
	}
	line := irc.Message{Source: c.prefix(), Command: "ACCOUNT", Params: []string{account}}.String()
	s.notifyPeersLocked(c, "account-notify", line)
	if c.server == nil && c.has("account-notify") {
		c.sendLine(line)
	}
}

// inviteNotifyLocked shows an invitation to the channel's ops that asked
// for invite-notify (not the inviter or the invited).
func (s *Server) inviteNotifyLocked(ch *Channel, from, to *Client) {
	line := irc.Message{Source: from.prefix(), Command: "INVITE", Params: []string{to.nick, ch.name}}.String()
	for m, mem := range ch.members {
		if m != from && m != to && mem.op && m.has("invite-notify") {
			m.sendLine(line)
		}
	}
}

// prefixFor is a member's status prefix as viewer should see it: with
// multi-prefix "@+" for an op with voice, otherwise only the highest.
func (ch *Channel) prefixFor(c, viewer *Client) string {
	m := ch.members[c]
	if m == nil {
		return ""
	}
	if viewer.has("multi-prefix") {
		p := ""
		if m.op {
			p += "@"
		}
		if m.voice {
			p += "+"
		}
		return p
	}
	return ch.statusPrefix(c)
}

// namesEntry is c as viewer sees it in NAMES.
func (ch *Channel) namesEntry(c, viewer *Client) string {
	if viewer.has("userhost-in-names") {
		return ch.prefixFor(c, viewer) + c.prefix()
	}
	return ch.prefixFor(c, viewer) + c.nick
}
