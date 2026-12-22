package server

import (
	"encoding/base64"
	"strings"

	"github.com/lindb88/GhostIRCd/internal/accounts"
	"github.com/lindb88/GhostIRCd/internal/irc"
)

// SASL (https://ircv3.net/specs/extensions/sasl-3.1), with the built-in
// accounts: PLAIN (account and password) and EXTERNAL (the client's TLS
// certificate, added to its account when it registered over TLS).

const (
	saslChunk    = 400  // AUTHENTICATE data comes in pieces of this size
	saslMaxBytes = 2048 // base64 in all, well above any PLAIN payload
	saslMaxFails = 5    // failed attempts before the connection is closed
)

var saslMechs = "PLAIN,EXTERNAL"

// AUTHENTICATE <mechanism> | <base64 chunk> | + | *
func (c *Client) handleAuthenticate(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	arg := m.Params[0]
	failed := func(code, text string) {
		c.saslMech = ""
		c.saslBuf.Reset()
		c.numeric(code, text)
	}
	switch {
	case !c.has("sasl") || !s.accountsAvailable():
		c.numeric(irc.ERR_SASLFAIL, "SASL authentication failed")
		return
	case c.acctBusy:
		return // answer pending; nothing to add
	case c.account != "":
		c.numeric(irc.ERR_SASLALREADY, "You have already authenticated using SASL")
		return
	case arg == "*":
		if c.saslMech != "" {
			failed(irc.ERR_SASLABORTED, "SASL authentication aborted")
		} else {
			c.numeric(irc.ERR_SASLFAIL, "SASL authentication failed")
		}
		return
	}

	if c.saslMech == "" {
		mech := strings.ToUpper(arg)
		switch {
		case mech != "PLAIN" && mech != "EXTERNAL":
			c.numeric(irc.RPL_SASLMECHS, saslMechs, "are available SASL mechanisms")
			c.numeric(irc.ERR_SASLFAIL, "SASL authentication failed")
		case mech == "EXTERNAL" && c.certFP == "":
			c.numeric(irc.ERR_SASLFAIL, "SASL EXTERNAL needs a TLS client certificate")
		default:
			c.saslMech = mech
			c.send(irc.Message{Command: "AUTHENTICATE", Params: []string{"+"}})
		}
		return
	}

	// Data: chunks of 400; a shorter one (or "+") ends it.
	if len(arg) > saslChunk {
		failed(irc.ERR_SASLTOOLONG, "SASL message too long")
		return
	}
	if arg != "+" {
		c.saslBuf.WriteString(arg)
	}
	if c.saslBuf.Len() > saslMaxBytes {
		failed(irc.ERR_SASLTOOLONG, "SASL message too long")
		return
	}
	if len(arg) == saslChunk {
		return // more to come
	}
	data, err := base64.StdEncoding.DecodeString(c.saslBuf.String())
	mech := c.saslMech
	c.saslMech = ""
	c.saslBuf.Reset()
	if err != nil {
		c.saslFailedLocked()
		return
	}

	var op acctOp
	switch mech {
	case "PLAIN":
		// authzid NUL authcid NUL password; authzid empty or the same.
		parts := strings.Split(string(data), "\x00")
		if len(parts) != 3 || parts[1] == "" || (parts[0] != "" && irc.Fold(parts[0]) != irc.Fold(parts[1])) {
			c.saslFailedLocked()
			return
		}
		op = acctOp{op: opLogin, account: parts[1], password: parts[2]}
	case "EXTERNAL":
		op = acctOp{op: opCert, account: string(data), certfp: c.certFP}
	}
	// The data was base64, so it can hold any bytes, also ones that no
	// IRC line can: spaces and line ends, which would change or add lines
	// on their way to the account server. No account has such a name or
	// password.
	if (op.account != "" && !irc.ValidNick(op.account, maxAccountLen)) ||
		(op.op == opLogin && !accounts.PossiblePassword(op.password)) {
		c.saslFailedLocked()
		return
	}
	if !s.allowLoginLocked(c) {
		c.saslFailedLocked()
		return
	}
	c.acctBusy = true
	s.accountRequestLocked(c, op, func(r acctResult) {
		c.acctBusy = false
		if r.ok || r.code != "INVALID_CREDENTIALS" {
			s.forgetLoginLocked(c)
		}
		if !r.ok {
			c.saslFailedLocked()
			return
		}
		s.setAccountLocked(c, r.account)
		c.loggedInLocked()
		c.numeric(irc.RPL_SASLSUCCESS, "SASL authentication successful")
	})
}

// saslFailedLocked answers 904, and closes a connection that keeps
// failing: each try costs the account server a password hash.
func (c *Client) saslFailedLocked() {
	c.saslFails++
	c.numeric(irc.ERR_SASLFAIL, "SASL authentication failed")
	if c.saslFails >= saslMaxFails {
		c.quit("Too many failed SASL attempts")
	}
}
