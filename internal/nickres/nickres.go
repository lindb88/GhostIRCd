// Package nickres decides which nicks ordinary users may not take: the
// names of network services and staff (on this network and the big
// networks users come from), every one-letter nick (Q, L, X, W, ...), and
// nicks made to look like any of these.
//
// Look-alikes are caught by comparing a "skeleton" of each nick: case
// folded (rfc1459), separators such as _ - ` ^ | [ ] { } \ removed,
// trailing digits removed, then digits and letter pairs that look like
// letters mapped to them (0→o, 1 and l→i, 3→e, 4→a, 5→s, 7→t, 8→b, rn→m,
// vv→w). So "N1ckServ", "nick_serv", "Q_", "Q2" and "ChanServ-" are all
// reserved, while "Quinn" or "R2D2" are not.
package nickres

import (
	"strings"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

// Builtin is the list of reserved names: services and staff names used on
// QuakeNet, Undernet, Libera.Chat, OFTC, EFnet, IRCnet, DALnet, Rizon,
// GameSurge and the common services packages (Anope, Atheme, srvx), plus
// generic names that pretend to be the network.
var Builtin = []string{
	// Services packages and the big networks.
	"NickServ", "ChanServ", "OperServ", "MemoServ", "HostServ", "BotServ",
	"HelpServ", "StatServ", "InfoServ", "SaslServ", "GameServ", "GroupServ",
	"AuthServ", "OpServ", "SpamServ", "SeenServ", "RootServ", "Global",
	"ChanFix", "Alis", "ProxyScan", "SpamScan", "TrojanScan", "Request",
	"UWorld", "Services", "Service", "IRCServices",
	// Network names.
	"QuakeNet", "Undernet", "Libera", "LiberaChat", "Freenode", "OFTC",
	"EFnet", "IRCnet", "DALnet", "Rizon", "GameSurge", "EsperNet",
	"Snoonet", "SwiftIRC", "GeekShed", "IRCHighway", "GhostIRCd",
	// Staff and the server itself.
	"IRC", "IRCd", "IRCop", "IRCops", "Oper", "Opers", "Operator",
	"Operators", "Admin", "Admins", "Administrator", "NetAdmin", "SysOp",
	"Root", "System", "Server", "Network", "Staff", "Support", "Help",
	"HelpDesk", "Info", "Security", "Abuse", "Official", "Moderator",
	"Owner", "Founder", "Anonymous", "Nobody", "Everyone", "Channel",
	"LocalHost", "PostMaster", "WebMaster", "HostMaster",
}

// Checker answers whether a nick is reserved.
type Checker struct {
	skeletons map[string]bool
	masks     []string
	patterns  bool // the one-letter and *Serv rules
}

// New makes a Checker. builtin adds the Builtin list and the one-letter and
// *Serv rules; extra entries are added too, and may be wildcard masks
// (matched against the nick as typed, case-insensitively) or plain names
// (whose look-alikes are reserved as well). network, if set, is reserved.
func New(builtin bool, network string, extra []string) *Checker {
	c := &Checker{skeletons: make(map[string]bool)}
	var names []string
	if builtin {
		names = append(names, Builtin...)
		if network != "" {
			names = append(names, network)
		}
	}
	for _, e := range extra {
		if strings.ContainsAny(e, "*?") {
			c.masks = append(c.masks, e)
		} else {
			names = append(names, e)
		}
	}
	for _, n := range names {
		if s := Skeleton(n); s != "" {
			c.skeletons[s] = true
		}
	}
	c.patterns = builtin
	return c
}

// Reserved reports whether an ordinary user may not take nick.
func (c *Checker) Reserved(nick string) bool {
	for _, m := range c.masks {
		if irc.Match(m, nick) {
			return true
		}
	}
	s := Skeleton(nick)
	if c.skeletons[s] {
		return true
	}
	if c.patterns {
		// Every one-letter nick, as used by QuakeNet (Q, L, S, ...) and
		// Undernet (X, W): "Q", "q_", "X|" and "W2" all count.
		if len(s) == 1 {
			return true
		}
		// Anything that ends like a service: "FooServ", "Serv".
		if strings.HasSuffix(s, "serv") {
			return true
		}
	}
	return false
}

// Skeleton reduces a nick to the form used for comparing look-alikes.
func Skeleton(nick string) string {
	var b strings.Builder
	for i := 0; i < len(nick); i++ {
		switch ch := irc.Fold(nick[i : i+1])[0]; {
		case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9':
			b.WriteByte(ch)
		}
	}
	s := strings.TrimRight(b.String(), "0123456789")
	if s == "" {
		return ""
	}
	s = strings.NewReplacer("rn", "m", "vv", "w").Replace(s)
	return strings.Map(func(r rune) rune {
		switch r {
		case '0':
			return 'o'
		case '1', 'l':
			return 'i'
		case '3':
			return 'e'
		case '4':
			return 'a'
		case '5':
			return 's'
		case '7':
			return 't'
		case '8':
			return 'b'
		}
		return r
	}, s)
}
