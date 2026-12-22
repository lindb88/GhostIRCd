package server

import (
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lindb88/GhostIRCd/internal/accounts"
	"github.com/lindb88/GhostIRCd/internal/irc"
	"github.com/lindb88/GhostIRCd/internal/p10"
)

// Built-in accounts (see docs/accounts.md).
//
// One server, the account-server of the config, keeps the accounts. A
// client's own server checks what it can (names, password length), then
// asks the account server: directly when it is the account server, else
// with XR over the network, answered by XS. On success the client's own
// server logs the client in and tells the network, as P10 servers always
// have for their own users (N with +r account, or AC).
//
//	<origin server> XR <account server> <reqid> <op> <account> <email|*> <certfp|*> :<password>
//	<account server> XS <origin server> <reqid> OK|FAIL <account|*> <code|*> :<text>
//
// XR and XS go only between GhostIRCd servers (flag G in SERVER), and
// XR, which carries passwords, only over TLS links.

const (
	acctRequestTimeout = 30 * time.Second
	acctWorkers        = 2  // password hashes at once on the account server
	acctMaxWaiting     = 32 // queued behind them before TEMPORARILY_UNAVAILABLE

	regAttemptsPerHour = 5 // REGISTER attempts per host (as for connection limits)

	// Failed SASL logins per host. Lower than the account's own limit
	// (accounts.failLimit), so that one host cannot lock an account's
	// owner out by guessing wrong on purpose.
	loginFailsPerHost = 10
	loginFailWindow   = 10 * time.Minute
)

// Account operations.
const (
	opRegister = "REGISTER"
	opLogin    = "LOGIN" // SASL PLAIN
	opCert     = "CERT"  // SASL EXTERNAL
)

type acctOp struct {
	op, account, email, password, certfp string
}

type acctResult struct {
	ok      bool
	account string
	code    string // on failure: a standard-replies code
	text    string
}

type acctPending struct {
	c     *Client
	done  func(acctResult)
	timer *time.Timer
}

func fail(code, text string) acctResult { return acctResult{code: code, text: text} }

// accountsAvailable says whether this network has built-in accounts.
func (s *Server) accountsAvailable() bool { return s.cfg.AccountServer != "" }

// accountRequestLocked runs op for c, on this server or the account
// server, and calls done with s.mu held, if c is still connected.
func (s *Server) accountRequestLocked(c *Client, op acctOp, done func(acctResult)) {
	finish := func(r acctResult) {
		select {
		case <-c.done:
			return
		default:
		}
		done(r)
	}
	if s.accounts != nil {
		go func() {
			r := s.runAccountOp(op)
			s.mu.Lock()
			defer s.mu.Unlock()
			finish(r)
		}()
		return
	}
	node := s.serverByNameLocked(s.cfg.AccountServer)
	if node == nil || !node.via.peerIsGhost() || !node.via.tlsOK {
		finish(fail("TEMPORARILY_UNAVAILABLE", "The account server cannot be reached"))
		return
	}
	s.acctSeq++
	reqid := s.numeric + strconv.FormatUint(s.acctSeq, 36)
	// Not p10t: that would shorten the password to make the line fit.
	line := p10.Format(s.numeric, "XR", true, node.numeric, reqid, op.op, op.account, orStar(op.email), orStar(op.certfp), op.password)
	if len(line) > maxP10Line {
		finish(fail("UNACCEPTABLE_PASSWORD", "The email address and password are too long together"))
		return
	}
	p := &acctPending{c: c, done: finish}
	p.timer = time.AfterFunc(acctRequestTimeout, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.acctPending[reqid] == p {
			delete(s.acctPending, reqid)
			finish(fail("TEMPORARILY_UNAVAILABLE", "The account server did not answer"))
		}
	})
	s.acctPending[reqid] = p
	node.via.send(line)
}

func orStar(v string) string {
	if v == "" {
		return "*"
	}
	return v
}

func unStar(v string) string {
	if v == "*" {
		return ""
	}
	return v
}

// acctWaiting counts requests queued for a worker.
var acctWaiting atomic.Int32

// runAccountOp does op against the store. It is slow (it hashes), so it
// runs without s.mu, at most acctWorkers at a time.
func (s *Server) runAccountOp(op acctOp) acctResult {
	if acctWaiting.Add(1) > acctMaxWaiting {
		acctWaiting.Add(-1)
		return fail("TEMPORARILY_UNAVAILABLE", "The account server is busy, try again soon")
	}
	s.acctSem <- struct{}{}
	acctWaiting.Add(-1)
	defer func() { <-s.acctSem }()

	switch op.op {
	case opRegister:
		if code, text := s.checkAccountName(op.account); code != "" {
			return fail(code, text)
		}
		err := s.accounts.Register(op.account, op.email, op.password, op.certfp)
		switch {
		case err == nil:
			return acctResult{ok: true, account: op.account, text: "Account created"}
		case errors.Is(err, accounts.ErrExists):
			return fail("ACCOUNT_EXISTS", "That account name is taken")
		case errors.Is(err, accounts.ErrWeakPassword):
			return fail("WEAK_PASSWORD", "The password must be at least "+strconv.Itoa(accounts.MinPassword)+" characters")
		case errors.Is(err, accounts.ErrBadPassChars):
			return fail("UNACCEPTABLE_PASSWORD", "That password is not allowed")
		case errors.Is(err, accounts.ErrBadEmail):
			return fail("INVALID_EMAIL", "That email address is not valid")
		default:
			s.log.Printf("accounts: registering %s: %v", op.account, err)
			return fail("TEMPORARILY_UNAVAILABLE", "Accounts cannot be saved right now")
		}
	case opLogin:
		name, err := s.accounts.Login(op.account, op.password)
		switch {
		case err == nil:
			return acctResult{ok: true, account: name}
		case errors.Is(err, accounts.ErrThrottled):
			return fail("THROTTLED", "Too many failed logins for that account, try again later")
		default:
			return fail("INVALID_CREDENTIALS", "Invalid account name or password")
		}
	case opCert:
		name, err := s.accounts.ByCert(op.certfp)
		if err != nil || (op.account != "" && irc.Fold(op.account) != irc.Fold(name)) {
			return fail("INVALID_CREDENTIALS", "No account has that certificate")
		}
		return acctResult{ok: true, account: name}
	}
	return fail("TEMPORARILY_UNAVAILABLE", "Unknown account operation")
}

// checkAccountName applies the network's rules for account names: those
// of nicks (an account name is the nick its owner will use), and never a
// reserved name.
func (s *Server) checkAccountName(name string) (code, text string) {
	if !irc.ValidNick(name, s.cfg.NickLen) || len(name) > maxAccountLen {
		return "BAD_ACCOUNT_NAME", "Account names follow the rules for nicks"
	}
	if s.reserved.Load().Reserved(name) {
		return "BAD_ACCOUNT_NAME", "That account name is reserved"
	}
	return "", ""
}

// setAccountLocked logs c in (or out, with ""), tells those who asked to
// know, and the network if c is already on it.
func (s *Server) setAccountLocked(c *Client, account string) {
	if c.account == account {
		return
	}
	c.account = account
	if !c.registered {
		return // the N line will carry it
	}
	s.accountNotifyLocked(c)
	if c.hidden {
		old := c.host
		s.hideHostLocked(c)
		if c.host != old {
			c.numeric(irc.RPL_HOSTHIDDEN, c.host, "is now your hidden host")
		}
	}
	if account == "" {
		s.toLinks(nil, s.p10(s.numeric, "AC", c.num, "U"))
	} else {
		s.toLinks(nil, s.p10(s.numeric, "AC", c.num, account))
	}
}

// loggedInLocked tells c it is logged in (900).
func (c *Client) loggedInLocked() {
	nick := c.nick
	if nick == "" {
		nick = "*"
	}
	c.numeric(irc.RPL_LOGGEDIN, nick+"!"+c.userOrStar()+"@"+c.host, c.account, "You are now logged in as "+c.account)
}

func (c *Client) userOrStar() string {
	if c.user == "" {
		return "*"
	}
	return c.user
}

// ---- REGISTER (IRCv3 draft/account-registration) ----

// REGISTER <account|*> <email|*> <password>
func (c *Client) handleRegister(m irc.Message) {
	s := c.s
	failf := func(code, account, text string) {
		c.send(irc.Message{Source: s.cfg.ServerName, Command: "FAIL", Params: []string{"REGISTER", code, orStar(account), text}})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	account := m.Params[0]
	if account == "*" {
		account = c.nick
	}
	switch {
	case !s.accountsAvailable():
		failf("TEMPORARILY_UNAVAILABLE", m.Params[0], "This network has no accounts")
		return
	case c.account != "":
		failf("ALREADY_AUTHENTICATED", c.account, "You are already logged in")
		return
	case c.acctBusy:
		failf("TEMPORARILY_UNAVAILABLE", account, "Wait for your last request to finish")
		return
	case account == "":
		failf("NEED_NICK", "*", "Choose a nick first, or name the account")
		return
	}
	if code, text := s.checkAccountName(account); code != "" {
		failf(code, account, text)
		return
	}
	email := unStar(m.Params[1])
	password := m.Params[2]
	if err := accounts.CheckPassword(password); err != nil {
		if errors.Is(err, accounts.ErrWeakPassword) {
			failf("WEAK_PASSWORD", account, "The password must be at least "+strconv.Itoa(accounts.MinPassword)+" characters")
		} else {
			failf("UNACCEPTABLE_PASSWORD", account, "That password is not allowed")
		}
		return
	}
	if !s.allowRegisterLocked(c) {
		failf("TEMPORARILY_UNAVAILABLE", account, "Too many registrations from your host, try again later")
		return
	}
	c.acctBusy = true
	op := acctOp{op: opRegister, account: account, email: email, password: password, certfp: c.certFP}
	s.accountRequestLocked(c, op, func(r acctResult) {
		c.acctBusy = false
		if !r.ok {
			failf(r.code, account, r.text)
			return
		}
		c.send(irc.Message{Source: s.cfg.ServerName, Command: "REGISTER", Params: []string{"SUCCESS", r.account, r.text}})
		s.setAccountLocked(c, r.account)
		c.loggedInLocked()
	})
}

// allowRegisterLocked limits REGISTER attempts per host, since each one
// costs the account server a password hash and adds to its file.
func (s *Server) allowRegisterLocked(c *Client) bool {
	key := s.hostKey(c.ip)
	now := time.Now()
	recent := recentTimes(s.regAttempts[key], now, time.Hour)
	if len(recent) >= regAttemptsPerHour && !c.oper {
		s.regAttempts[key] = recent
		return false
	}
	s.regAttempts[key] = append(recent, now)
	return true
}

// allowLoginLocked limits failed SASL logins per host. The attempt counts
// from the start, so many at once count too; forgetLoginLocked takes it
// back if it did not fail.
func (s *Server) allowLoginLocked(c *Client) bool {
	key := s.hostKey(c.ip)
	now := time.Now()
	recent := recentTimes(s.loginFails[key], now, loginFailWindow)
	if len(recent) >= loginFailsPerHost {
		s.loginFails[key] = recent
		return false
	}
	s.loginFails[key] = append(recent, now)
	return true
}

func (s *Server) forgetLoginLocked(c *Client) {
	key := s.hostKey(c.ip)
	if t := s.loginFails[key]; len(t) > 1 {
		s.loginFails[key] = t[:len(t)-1]
	} else {
		delete(s.loginFails, key)
	}
}

// recentTimes keeps the times within window of now, in place.
func recentTimes(times []time.Time, now time.Time, window time.Duration) []time.Time {
	recent := times[:0]
	for _, t := range times {
		if now.Sub(t) < window {
			recent = append(recent, t)
		}
	}
	return recent
}

// expireAttemptsLocked forgets hosts whose attempts no longer count.
func (s *Server) expireAttemptsLocked(now time.Time) {
	for _, m := range []struct {
		byHost map[string][]time.Time
		window time.Duration
	}{{s.regAttempts, time.Hour}, {s.loginFails, loginFailWindow}} {
		for key, times := range m.byHost {
			if recent := recentTimes(times, now, m.window); len(recent) == 0 {
				delete(m.byHost, key)
			} else {
				m.byHost[key] = recent
			}
		}
	}
}

// ---- XR and XS, between GhostIRCd servers ----

// XR <target> <reqid> <op> <account> <email|*> <certfp|*> :<password>
func (s *Server) inAccountRequestLocked(l *link, o origin, p []string, raw string) {
	if len(p) < 7 {
		return
	}
	target := s.servers[p[0]]
	if p[0] != s.numeric {
		// Not for us: on towards it, between GhostIRCd servers over TLS.
		if target != nil && target.via != l && target.via.peerIsGhost() && target.via.tlsOK {
			target.via.send(raw)
		}
		return
	}
	reply := func(r acctResult) {
		status, code := "FAIL", orStar(r.code)
		if r.ok {
			status = "OK"
		}
		line := s.p10t(s.numeric, "XS", o.srv.numeric, p[1], status, orStar(r.account), code, r.text)
		if o.srv.via != nil {
			o.srv.via.send(line)
		}
	}
	if s.accounts == nil {
		reply(fail("TEMPORARILY_UNAVAILABLE", "This server does not keep the accounts"))
		return
	}
	op := acctOp{op: p[2], account: p[3], email: unStar(p[4]), certfp: unStar(p[5]), password: p[6]}
	go func() {
		r := s.runAccountOp(op)
		s.mu.Lock()
		defer s.mu.Unlock()
		reply(r)
	}()
}

// XS <target> <reqid> OK|FAIL <account|*> <code|*> :<text>
func (s *Server) inAccountReplyLocked(l *link, o origin, p []string, raw string) {
	if len(p) < 6 {
		return
	}
	if p[0] != s.numeric {
		if target := s.servers[p[0]]; target != nil && target.via != l && target.via.peerIsGhost() {
			target.via.send(raw)
		}
		return
	}
	pend := s.acctPending[p[1]]
	if pend == nil {
		return
	}
	delete(s.acctPending, p[1])
	pend.timer.Stop()
	r := acctResult{ok: p[2] == "OK", account: unStar(p[3]), code: unStar(p[4]), text: p[5]}
	if r.ok && (r.account == "" || len(r.account) > maxAccountLen || strings.ContainsAny(r.account, " :,*?!@")) {
		r = fail("TEMPORARILY_UNAVAILABLE", "The account server sent a bad answer")
	}
	pend.done(r)
}

// peerIsGhost: the server at the other end of l is a GhostIRCd server,
// so it understands XR and XS.
func (l *link) peerIsGhost() bool { return l != nil && l.node != nil && l.node.ghost }
