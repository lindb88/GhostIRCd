package server

import (
	"crypto/subtle"
	"fmt"
	"strings"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/crypt"
	"github.com/lindb88/GhostIRCd/internal/irc"
)

const maxFailedOpers = 3

// A hash to check against when there is no such oper, so a failed OPER
// takes as long whether the name exists or not.
var dummyHash = func() string {
	h, err := crypt.Hash("ghostircd")
	if err != nil {
		panic(err)
	}
	return h
}()

// snoticeLocked sends a server notice to every operator with +s.
func (s *Server) snoticeLocked(text string) {
	for c := range s.clients {
		if c.oper && c.snotices {
			c.notice(c.nick, "*** Notice -- "+text)
		}
	}
}

func (s *Server) snotice(text string) {
	s.mu.Lock()
	s.snoticeLocked(text)
	s.mu.Unlock()
}

// requireOper sends 481 and returns false if c is not an operator.
func (c *Client) requireOper() bool {
	if !c.oper {
		c.numeric(irc.ERR_NOPRIVILEGES, "Permission Denied: Insufficient privileges")
	}
	return c.oper
}

// OPER name [password]: a password, a TLS client certificate, or both, as
// the oper line asks; and the connection must come from one of its hosts.
func (c *Client) handleOper(m irc.Message) {
	name := m.Params[0]
	password := ""
	if len(m.Params) > 1 {
		password = m.Params[1]
	}
	var o *config.Oper
	for _, cand := range *c.s.opers.Load() {
		if strings.EqualFold(cand.Name, name) {
			cand := cand
			o = &cand
			break
		}
	}

	fail := func(code, text, why string) {
		c.failedOpers++
		c.numeric(code, text)
		c.s.log.Printf("failed OPER by %s (%s@%s) as %s: %s", c.nick, c.user, c.realHost, name, why)
		c.s.snotice(fmt.Sprintf("Failed OPER attempt by %s (%s@%s) as %s: %s", c.nick, c.user, c.realHost, name, why))
		if c.failedOpers >= maxFailedOpers {
			c.quit("Too many failed OPER attempts")
		}
	}

	if o == nil {
		crypt.Verify(dummyHash, password)
		fail(irc.ERR_NOOPERHOST, "No O-lines for your host", "no such oper")
		return
	}
	hostOK := false
	for _, mask := range o.Hosts {
		if irc.Match(mask, c.user+"@"+c.realHost) || irc.Match(mask, c.user+"@"+displayIP(c.ip)) {
			hostOK = true
			break
		}
	}
	if !hostOK {
		crypt.Verify(dummyHash, password)
		fail(irc.ERR_NOOPERHOST, "No O-lines for your host", "host does not match")
		return
	}
	if o.CertFP != "" && subtle.ConstantTimeCompare([]byte(c.certFP), []byte(o.CertFP)) != 1 {
		crypt.Verify(dummyHash, password)
		fail(irc.ERR_NOOPERHOST, "No O-lines for your host", "client certificate does not match")
		return
	}
	if o.PasswordHash != "" && !crypt.Verify(o.PasswordHash, password) {
		fail(irc.ERR_PASSWDMISMATCH, "Password Incorrect", "wrong password")
		return
	}

	s := c.s
	s.mu.Lock()
	if !c.oper {
		c.oper = true
		s.operCount++
	}
	c.operName = o.Name
	c.snotices = true
	s.snoticeLocked(fmt.Sprintf("%s (%s@%s) is now an IRC operator (O) as %s", c.nick, c.user, c.realHost, o.Name))
	s.mu.Unlock()
	s.log.Printf("OPER: %s (%s@%s) as %s", c.nick, c.user, c.realHost, o.Name)
	c.failedOpers = 0
	s.mu.Lock()
	s.toLinks(nil, s.p10(c.num, "M", c.nick, "+o"))
	s.mu.Unlock()
	c.numeric(irc.RPL_YOUREOPER, "You are now an IRC operator")
	c.send(irc.Message{Source: c.nick, Command: "MODE", Params: []string{c.nick, "+os"}})
}

// deoperLocked takes operator status from c (MODE -o).
func (s *Server) deoperLocked(c *Client) {
	if c.oper {
		c.oper = false
		c.snotices = false
		s.operCount--
		s.snoticeLocked(fmt.Sprintf("%s (%s@%s) is no longer an IRC operator", c.nick, c.user, c.realHost))
	}
}

func (c *Client) handleKill(m irc.Message) {
	if !c.requireOper() {
		return
	}
	reason := c.nick
	if len(m.Params) > 1 && m.Params[1] != "" {
		reason = truncate(m.Params[1], kickLen)
	}
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.clientLocked(m.Params[0])
	if t == nil {
		c.numeric(irc.ERR_NOSUCHNICK, m.Params[0], "No such nick")
		return
	}
	if t.service {
		c.numeric(irc.ERR_ISCHANSERVICE, t.nick, "*", "Cannot kill a network service")
		return
	}
	s.snoticeLocked(fmt.Sprintf("Received KILL message for %s!%s@%s from %s (%s)", t.nick, t.user, t.realHost, c.nick, reason))
	s.log.Printf("KILL: %s killed %s!%s@%s (%s)", c.nick, t.nick, t.user, t.realHost, reason)
	if t.server != nil {
		s.toLinks(nil, s.p10t(c.num, "D", t.num, s.cfg.ServerName+"!"+c.nick+" ("+reason+")"))
		s.removeRemoteUserLocked(t, fmt.Sprintf("Killed (%s (%s))", c.nick, reason))
		return
	}
	t.send(c.from("KILL", t.nick, reason))
	t.quit(fmt.Sprintf("Killed (%s (%s))", c.nick, reason))
}

func (c *Client) handleWallops(m irc.Message) {
	if !c.requireOper() {
		return
	}
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	s.toLinks(nil, s.p10t(c.num, "WA", m.Params[0]))
	line := c.from("WALLOPS", m.Params[0]).String()
	for t := range s.clients {
		if t.registered && t.wallops {
			t.sendLine(line)
		}
	}
}

func (c *Client) handleRehash(irc.Message) {
	if !c.requireOper() {
		return
	}
	file := c.s.cfg.Path
	if file == "" {
		file = "(no file)"
	}
	c.numeric(irc.RPL_REHASHING, file, "Rehashing")
	c.s.log.Printf("REHASH by %s", c.nick)
	if err := c.s.Reload(); err != nil {
		c.notice(c.nick, "*** Rehash failed, the old settings are kept: "+err.Error())
		c.s.snotice(fmt.Sprintf("%s is rehashing the server config file: failed: %v", c.nick, err))
		return
	}
	c.s.snotice(c.nick + " is rehashing the server config file")
}
