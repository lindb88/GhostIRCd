package server

import (
	"crypto/tls"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
	"github.com/lindb88/GhostIRCd/internal/version"
)

type command struct {
	fn        func(*Client, irc.Message)
	minParams int
	preReg    bool // allowed before registration
}

var commands map[string]command

func init() {
	commands = map[string]command{
		"CAP":     {fn: (*Client).handleCap, minParams: 1, preReg: true},
		"NICK":    {fn: (*Client).handleNick, preReg: true},
		"USER":    {fn: (*Client).handleUser, minParams: 4, preReg: true},
		"PASS":    {fn: (*Client).handlePass, minParams: 1, preReg: true},
		"PING":    {fn: (*Client).handlePing, preReg: true},
		"PONG":    {fn: func(*Client, irc.Message) {}, preReg: true},
		"QUIT":    {fn: (*Client).handleQuit, preReg: true},
		"MODE":    {fn: (*Client).handleMode, minParams: 1},
		"MOTD":    {fn: func(c *Client, _ irc.Message) { c.sendMOTD() }},
		"LUSERS":  {fn: func(c *Client, _ irc.Message) { c.sendLusers() }},
		"VERSION": {fn: (*Client).handleVersion},
		"TIME":    {fn: (*Client).handleTime},

		"JOIN":     {fn: (*Client).handleJoin, minParams: 1},
		"PART":     {fn: (*Client).handlePart, minParams: 1},
		"PRIVMSG":  {fn: (*Client).handlePrivmsg},
		"NOTICE":   {fn: (*Client).handleNotice},
		"CPRIVMSG": {fn: (*Client).handleCprivmsg},
		"CNOTICE":  {fn: (*Client).handleCnotice},
		"TOPIC":    {fn: (*Client).handleTopic, minParams: 1},
		"NAMES":    {fn: (*Client).handleNames},
		"KICK":     {fn: (*Client).handleKick, minParams: 2},
		"INVITE":   {fn: (*Client).handleInvite, minParams: 2},
		"LIST":     {fn: (*Client).handleList},

		"WHO":      {fn: (*Client).handleWho, minParams: 1},
		"WHOIS":    {fn: (*Client).handleWhois},
		"AWAY":     {fn: (*Client).handleAway},
		"ISON":     {fn: (*Client).handleIson, minParams: 1},
		"USERHOST": {fn: (*Client).handleUserhost, minParams: 1},

		"OPER":    {fn: (*Client).handleOper, minParams: 1},
		"KILL":    {fn: (*Client).handleKill, minParams: 1},
		"WALLOPS": {fn: (*Client).handleWallops, minParams: 1},
		"REHASH":  {fn: (*Client).handleRehash},
		"GLINE":   {fn: (*Client).handleGline},
		"LINKS":   {fn: (*Client).handleLinks},
		"CONNECT": {fn: (*Client).handleConnect, minParams: 1},
		"SQUIT":   {fn: (*Client).handleSquit, minParams: 1},
	}
}

func (c *Client) handleLine(line string) {
	msg, err := irc.Parse(line)
	if err != nil {
		return
	}
	body := line
	if strings.HasPrefix(line, "@") {
		_, body, _ = strings.Cut(line, " ")
	}
	if len(body) > maxBodyBytes-2 {
		c.numeric(irc.ERR_INPUTTOOLONG, "Input line was too long")
		return
	}
	cmd, ok := commands[msg.Command]
	switch {
	case !ok && c.registered:
		c.numeric(irc.ERR_UNKNOWNCOMMAND, msg.Command, "Unknown command")
	case !ok || (!c.registered && !cmd.preReg):
		c.numeric(irc.ERR_NOTREGISTERED, "You have not registered")
	case len(msg.Params) < cmd.minParams:
		c.numeric(irc.ERR_NEEDMOREPARAMS, msg.Command, "Not enough parameters")
	default:
		cmd.fn(c, msg)
	}
}

// CAP: GhostIRCd offers no capabilities yet, but answers the negotiation so
// modern clients register without waiting for a timeout.
func (c *Client) handleCap(m irc.Message) {
	target := c.nick
	if target == "" {
		target = "*"
	}
	sub := strings.ToUpper(m.Params[0])
	reply := func(params ...string) {
		c.send(irc.Message{Source: c.s.cfg.ServerName, Command: "CAP", Params: append([]string{target}, params...)})
	}
	switch sub {
	case "LS":
		if !c.registered {
			c.capNegotiating = true
		}
		reply("LS", "")
	case "LIST":
		reply("LIST", "")
	case "REQ":
		if !c.registered {
			c.capNegotiating = true
		}
		req := ""
		if len(m.Params) > 1 {
			req = m.Params[1]
		}
		reply("NAK", req)
	case "END":
		if !c.registered {
			c.capNegotiating = false
			c.tryRegister()
		}
	default:
		c.numeric(irc.ERR_INVALIDCAPCMD, sub, "Invalid CAP command")
	}
}

func (c *Client) handleNick(m irc.Message) {
	if len(m.Params) == 0 || m.Params[0] == "" {
		c.numeric(irc.ERR_NONICKNAMEGIVEN, "No nickname given")
		return
	}
	nick := m.Params[0]
	if n := c.s.cfg.NickLen; len(nick) > n {
		nick = nick[:n] // ircu cuts long nicks rather than refusing them
	}
	if !irc.ValidNick(nick, c.s.cfg.NickLen) {
		c.numeric(irc.ERR_ERRONEUSNICKNAME, nick, "Erroneous Nickname")
		return
	}
	if nick == c.nick {
		return
	}
	// A reserved nick may still change case, should it ever be held.
	if c.s.reserved.Load().Reserved(nick) && !irc.Equal(nick, c.nick) {
		c.numeric(irc.ERR_ERRONEUSNICKNAME, nick, "Nickname is reserved")
		return
	}
	s := c.s
	s.mu.Lock()
	oldPrefix := c.prefix()
	ok := s.changeNickLocked(c, nick)
	if ok && c.registered {
		line := irc.Message{Source: oldPrefix, Command: "NICK", Params: []string{nick}}.String()
		c.sendLine(line)
		for p := range s.peersLocked(c) {
			p.sendLine(line)
		}
		c.nickTS = time.Now().Unix()
		s.toLinks(nil, s.p10(c.num, "N", nick, strconv.FormatInt(c.nickTS, 10)))
	}
	s.mu.Unlock()
	if !ok {
		c.numeric(irc.ERR_NICKNAMEINUSE, nick, "Nickname is already in use")
		return
	}
	c.tryRegister()
}

func (c *Client) handleUser(m irc.Message) {
	if c.registered || c.user != "" {
		c.numeric(irc.ERR_ALREADYREGISTRED, "You may not reregister")
		return
	}
	// No ident lookup yet, so the user name gets ircu's '~' prefix.
	c.user = "~" + cleanUser(m.Params[0], userLen-1)
	c.realname = truncate(m.Params[3], realnameLen)
	c.tryRegister()
}

func (c *Client) handlePass(irc.Message) {
	if c.registered {
		c.numeric(irc.ERR_ALREADYREGISTRED, "You may not reregister")
	}
	// Connection passwords are not used yet.
}

func (c *Client) handlePing(m irc.Message) {
	if len(m.Params) == 0 || m.Params[0] == "" {
		c.numeric(irc.ERR_NOORIGIN, "No origin specified")
		return
	}
	name := c.s.cfg.ServerName
	c.send(irc.Message{Source: name, Command: "PONG", Params: []string{name, m.Params[0]}})
}

func (c *Client) handleQuit(m irc.Message) {
	reason := "Quit"
	if len(m.Params) > 0 && m.Params[0] != "" {
		reason = "Quit: " + truncate(m.Params[0], 300)
	}
	c.quit(reason)
}

func (c *Client) handleMode(m irc.Message) {
	target := m.Params[0]
	if irc.IsChannel(target) {
		c.handleChannelMode(m)
		return
	}
	if !irc.Equal(target, c.nick) {
		c.numeric(irc.ERR_USERSDONTMATCH, "Can't change mode for other users")
		return
	}
	if len(m.Params) == 1 {
		c.numeric(irc.RPL_UMODEIS, c.modeString())
		return
	}
	adding, unknown, hostChanged := true, false, false
	var added, removed strings.Builder
	for _, ch := range m.Params[1] {
		switch ch {
		case '+':
			adding = true
		case '-':
			adding = false
		case 'i':
			if c.invisible != adding {
				c.s.setInvisible(c, adding)
				userModeChange(&added, &removed, adding, 'i')
			}
		case 'x':
			// As in ircu, a hidden host cannot be shown again with -x.
			if adding && !c.hidden {
				s := c.s
				s.mu.Lock()
				ok := s.hideHostLocked(c)
				s.mu.Unlock()
				if ok {
					userModeChange(&added, &removed, true, 'x')
					hostChanged = true
				} else {
					c.notice(c.nick, "*** Hidden hosts are not enabled on this server")
				}
			}
		case 'w':
			if c.wallops != adding {
				c.s.mu.Lock()
				c.wallops = adding
				c.s.mu.Unlock()
				userModeChange(&added, &removed, adding, 'w')
			}
		case 'o':
			// Only OPER gives +o; anyone can drop it.
			if !adding && c.oper {
				c.s.mu.Lock()
				c.s.deoperLocked(c)
				c.s.mu.Unlock()
				userModeChange(&added, &removed, false, 'o')
				userModeChange(&added, &removed, false, 's')
			}
		case 's':
			if c.oper && c.snotices != adding {
				c.s.mu.Lock()
				c.snotices = adding
				c.s.mu.Unlock()
				userModeChange(&added, &removed, adding, 's')
			}
		default:
			unknown = true
		}
	}
	change := ""
	if added.Len() > 0 {
		change += "+" + added.String()
	}
	if removed.Len() > 0 {
		change += "-" + removed.String()
	}
	if change != "" {
		c.send(irc.Message{Source: c.nick, Command: "MODE", Params: []string{c.nick, change}})
		// Other servers learn of every user mode but +s.
		if net := strings.ReplaceAll(change, "s", ""); strings.ContainsAny(net, "iowx") {
			net = strings.TrimSuffix(strings.TrimSuffix(net, "+"), "-")
			c.s.mu.Lock()
			c.s.toLinks(nil, c.s.p10(c.num, "M", c.nick, net))
			c.s.mu.Unlock()
		}
	}
	if hostChanged {
		c.numeric(irc.RPL_HOSTHIDDEN, c.host, "is now your hidden host")
	}
	if unknown {
		c.numeric(irc.ERR_UMODEUNKNOWNFLAG, "Unknown MODE flag")
	}
}

func userModeChange(added, removed *strings.Builder, adding bool, ch rune) {
	if adding {
		added.WriteRune(ch)
	} else {
		removed.WriteRune(ch)
	}
}

func (c *Client) modeString() string {
	s := "+"
	if c.invisible {
		s += "i"
	}
	if c.oper {
		s += "o"
	}
	if c.snotices {
		s += "s"
	}
	if c.wallops {
		s += "w"
	}
	if c.hidden {
		s += "x"
	}
	return s
}

func (c *Client) handleVersion(irc.Message) {
	c.numeric(irc.RPL_VERSION, version.String(), c.s.cfg.ServerName,
		fmt.Sprintf("%s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH))
	c.sendISupport()
}

func (c *Client) handleTime(irc.Message) {
	c.numeric(irc.RPL_TIME, c.s.cfg.ServerName, time.Now().Format("Monday January 2 2006 -- 15:04:05 -07:00"))
}

func (c *Client) tryRegister() {
	if c.registered || c.nick == "" || c.user == "" || c.capNegotiating {
		return
	}
	if c.s.cfg.AutoHiddenHost {
		c.s.mu.Lock()
		c.s.hideHostLocked(c)
		c.s.mu.Unlock()
	}
	c.s.mu.Lock()
	g := c.s.glineForLocked(c)
	c.s.mu.Unlock()
	if g != nil {
		c.quit("G-lined (" + g.reason + ")")
		return
	}
	c.s.markRegistered(c)
	c.s.log.Printf("registered %s (%s)", c.prefix(), c.ip)

	cfg := c.s.cfg
	c.numeric(irc.RPL_WELCOME, fmt.Sprintf("Welcome to the %s IRC Network, %s", cfg.Network, c.prefix()))
	c.numeric(irc.RPL_YOURHOST, fmt.Sprintf("Your host is %s, running version %s", cfg.ServerName, version.String()))
	c.numeric(irc.RPL_CREATED, "This server was created "+c.s.created.Format("Mon Jan 2 2006 at 15:04:05 MST"))
	c.numeric(irc.RPL_MYINFO, cfg.ServerName, version.String(), "iosw"+"x", "biklmnopstv", "bklov")
	c.sendISupport()
	c.sendLusers()
	c.sendMOTD()
	if c.hidden {
		c.send(irc.Message{Source: c.nick, Command: "MODE", Params: []string{c.nick, "+x"}})
		c.numeric(irc.RPL_HOSTHIDDEN, c.host, "is now your hidden host")
	}
	if c.secure {
		c.notice(c.nick, fmt.Sprintf("*** You are connected with %s (%s)",
			tls.VersionName(c.tlsState.Version), tls.CipherSuiteName(c.tlsState.CipherSuite)))
		if c.certFP != "" {
			c.notice(c.nick, "*** Your client certificate fingerprint is "+c.certFP)
		}
	}
}

// sendISupport sends the 005 lines, modelled on snircd's.
func (c *Client) sendISupport() {
	cfg := c.s.cfg
	nickLen := strconv.Itoa(cfg.NickLen)
	c.numeric(irc.RPL_ISUPPORT,
		"WHOX", "CPRIVMSG", "CNOTICE", "AWAYLEN="+strconv.Itoa(awayLen),
		"MAXCHANNELS="+strconv.Itoa(maxChannels), "CHANLIMIT=#&:"+strconv.Itoa(maxChannels),
		"MAXBANS="+strconv.Itoa(maxBans), "MAXLIST=b:"+strconv.Itoa(maxBans),
		"MODES="+strconv.Itoa(maxModeParams),
		"NICKLEN="+nickLen, "TOPICLEN="+strconv.Itoa(topicLen), "KICKLEN="+strconv.Itoa(kickLen),
		"are supported by this server")
	c.numeric(irc.RPL_ISUPPORT,
		"MAXNICKLEN="+nickLen, "USERLEN="+strconv.Itoa(userLen),
		"CHANNELLEN="+strconv.Itoa(channelLen), "CHANTYPES=#&",
		"PREFIX=(ov)@+", "STATUSMSG=@+", "CHANMODES=b,k,l,imnpst",
		"CASEMAPPING=rfc1459", "NETWORK="+cfg.Network,
		"MAXTARGETS="+strconv.Itoa(maxTargets),
		"TARGMAX=PRIVMSG:"+strconv.Itoa(maxTargets)+",NOTICE:"+strconv.Itoa(maxTargets)+",KICK:"+strconv.Itoa(maxTargets)+",WHOIS:"+strconv.Itoa(maxTargets)+",JOIN:,PART:,NAMES:,LIST:",
		"are supported by this server")
}

func (c *Client) sendLusers() {
	st := c.s.stats()
	c.numeric(irc.RPL_LUSERCLIENT, fmt.Sprintf("There are %d users and %d invisible on %d servers",
		st.users-st.invisible, st.invisible, st.servers+1))
	if st.opers > 0 {
		c.numeric(irc.RPL_LUSEROP, strconv.Itoa(st.opers), "operator(s) online")
	}
	if st.unknown > 0 {
		c.numeric(irc.RPL_LUSERUNKNOWN, strconv.Itoa(st.unknown), "unknown connection(s)")
	}
	if st.channels > 0 {
		c.numeric(irc.RPL_LUSERCHANNELS, strconv.Itoa(st.channels), "channels formed")
	}
	c.numeric(irc.RPL_LUSERME, fmt.Sprintf("I have %d clients and %d servers", st.localUsers, st.links))
	c.numeric(irc.RPL_LOCALUSERS, strconv.Itoa(st.localUsers), strconv.Itoa(st.maxLocalUsers),
		fmt.Sprintf("Current local users %d, max %d", st.localUsers, st.maxLocalUsers))
	c.numeric(irc.RPL_GLOBALUSERS, strconv.Itoa(st.users), strconv.Itoa(st.maxUsers),
		fmt.Sprintf("Current global users %d, max %d", st.users, st.maxUsers))
}

func (c *Client) sendMOTD() {
	lines := *c.s.motd.Load()
	if len(lines) == 0 {
		c.numeric(irc.ERR_NOMOTD, "MOTD File is missing")
		return
	}
	c.numeric(irc.RPL_MOTDSTART, fmt.Sprintf("- %s Message of the Day -", c.s.cfg.ServerName))
	for _, l := range lines {
		c.numeric(irc.RPL_MOTD, "- "+l)
	}
	c.numeric(irc.RPL_ENDOFMOTD, "End of /MOTD command.")
}

// cleanUser keeps the characters ircu allows in a user name.
func cleanUser(u string, limit int) string {
	var b strings.Builder
	for i := 0; i < len(u) && b.Len() < limit; i++ {
		ch := u[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.IndexByte("-_.[]{}|^`\\", ch) >= 0 {
			b.WriteByte(ch)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
