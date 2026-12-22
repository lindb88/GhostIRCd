package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

// Every handler here holds Server.mu for its whole run: channel state is
// shared, and sending only queues lines, so this never blocks on a network.

func (c *Client) from(command string, params ...string) irc.Message {
	return irc.Message{Source: c.prefix(), Command: command, Params: params}
}

func (c *Client) handleJoin(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()

	if m.Params[0] == "0" {
		for ch := range c.channels {
			ch.broadcast(c.from("PART", ch.name), nil)
			s.partLocked(c, ch)
		}
		s.toLinks(nil, s.p10(c.num, "J", "0"))
		return
	}
	var keys []string
	if len(m.Params) > 1 {
		keys = strings.Split(m.Params[1], ",")
	}
	for i, name := range strings.Split(m.Params[0], ",") {
		if name == "" {
			continue
		}
		key := ""
		if i < len(keys) {
			key = keys[i]
		}
		c.joinLocked(name, key)
	}
}

func (c *Client) joinLocked(name, key string) {
	s := c.s
	if !irc.ValidChannel(name, channelLen) {
		c.numeric(irc.ERR_NOSUCHCHANNEL, name, "No such channel")
		return
	}
	ch := s.channelLocked(name)
	if ch != nil {
		if _, on := ch.members[c]; on {
			return
		}
	}
	if len(c.channels) >= maxChannels {
		c.numeric(irc.ERR_TOOMANYCHANNELS, name, "You have joined too many channels")
		return
	}

	creating := ch == nil
	// Joining an existing channel uses a target; creating one does not.
	if !c.checkTarget(name, creating, false) {
		return
	}
	if creating {
		ch = newChannel(name)
		s.channels[irc.Fold(name)] = ch
	} else if _, invited := c.invites[ch]; !invited {
		// An invitation lets a user past +i, +k, +l and bans, as in ircu.
		switch {
		case ch.inviteOnly:
			c.numeric(irc.ERR_INVITEONLYCHAN, ch.name, "Cannot join channel (+i)")
			return
		case ch.key != "" && key != ch.key:
			c.numeric(irc.ERR_BADCHANNELKEY, ch.name, "Cannot join channel (+k)")
			return
		case ch.limit > 0 && len(ch.members) >= ch.limit:
			c.numeric(irc.ERR_CHANNELISFULL, ch.name, "Cannot join channel (+l)")
			return
		case ch.banned(c):
			c.numeric(irc.ERR_BANNEDFROMCHAN, ch.name, "Cannot join channel (+b)")
			return
		}
	}

	ch.members[c] = &member{op: creating}
	c.channels[ch] = struct{}{}
	delete(c.invites, ch)

	s.announceJoinLocked(ch, c, nil)
	ts := strconv.FormatInt(ch.created.Unix(), 10)
	if creating {
		modes, _ := ch.modes(true)
		c.send(irc.Message{Source: s.cfg.ServerName, Command: "MODE", Params: []string{ch.name, modes}})
		s.chanToLinks(ch, s.p10(c.num, "C", ch.name, ts))
		s.chanToLinks(ch, s.p10(c.num, "M", ch.name, modes, ts))
	} else {
		s.chanToLinks(ch, s.p10(c.num, "J", ch.name, ts))
	}
	if ch.topic != "" {
		c.sendTopicLocked(ch)
	}
	c.sendNamesLocked(ch)
}

func (c *Client) handlePart(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	reason := ""
	if len(m.Params) > 1 {
		reason = truncate(m.Params[1], topicLen)
	}
	for _, name := range strings.Split(m.Params[0], ",") {
		ch := s.channelLocked(name)
		switch {
		case ch == nil:
			c.numeric(irc.ERR_NOSUCHCHANNEL, name, "No such channel")
			continue
		case ch.members[c] == nil:
			c.numeric(irc.ERR_NOTONCHANNEL, ch.name, "You're not on that channel")
			continue
		}
		msg := c.from("PART", ch.name)
		if reason != "" {
			msg.Params = append(msg.Params, reason)
			s.chanToLinks(ch, s.p10t(c.num, "L", ch.name, reason))
		} else {
			s.chanToLinks(ch, s.p10(c.num, "L", ch.name))
		}
		ch.broadcast(msg, nil)
		s.partLocked(c, ch)
	}
}

func (c *Client) handlePrivmsg(m irc.Message) { c.message(m, false) }
func (c *Client) handleNotice(m irc.Message)  { c.message(m, true) }
func (c *Client) handleTagmsg(m irc.Message)  { c.message(m, false) }

// message delivers PRIVMSG, NOTICE or TAGMSG. Errors are not sent for
// NOTICE, so that two bots can never answer each other's errors forever.
//
// TAGMSG (message-tags) carries only tags, such as +typing or
// +draft/react, and reaches only users on this server that asked for
// message-tags: P10 has no way to carry it to other servers yet.
func (c *Client) message(m irc.Message, notice bool) {
	tagmsg := m.Command == "TAGMSG"
	errorf := func(code string, params ...string) {
		if !notice {
			c.numeric(code, params...)
		}
	}
	switch {
	case len(m.Params) == 0 || m.Params[0] == "":
		errorf(irc.ERR_NORECIPIENT, "No recipient given ("+m.Command+")")
		return
	case !tagmsg && (len(m.Params) < 2 || m.Params[1] == ""):
		errorf(irc.ERR_NOTEXTTOSEND, "No text to send")
		return
	}
	text := ""
	if !tagmsg {
		text = m.Params[1]
	}

	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	c.idleSince = time.Now()

	seen := make(map[string]bool)
	count := 0
	for _, target := range strings.Split(m.Params[0], ",") {
		if target == "" || seen[irc.Fold(target)] {
			continue
		}
		seen[irc.Fold(target)] = true
		if count++; count > maxTargets {
			errorf(irc.ERR_TOOMANYTARGETS, target, "Too many targets")
			continue
		}

		// STATUSMSG: "@#chan" reaches the ops, "+#chan" ops and voices.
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
				errorf(irc.ERR_NOSUCHCHANNEL, name, "No such channel")
				continue
			}
			if !ch.canSpeak(c) {
				errorf(irc.ERR_CANNOTSENDTOCHAN, ch.name, "Cannot send to channel")
				continue
			}
			if !c.checkTarget(ch.name, false, notice) {
				continue
			}
			mt := newMsgTags(c, m.Tags)
			switch {
			case tagmsg:
				// Not carried over P10.
			case notice && status == "@":
				// ircu's WALLCHOPS and WALLVOICES.
				s.toChannelLinks(ch, nil, s.p10t(c.num, "WC", ch.name, text))
			case notice && status == "+":
				s.toChannelLinks(ch, nil, s.p10t(c.num, "WV", ch.name, text))
			case notice:
				s.toChannelLinks(ch, nil, s.p10t(c.num, "O", status+ch.name, text))
			default:
				s.toChannelLinks(ch, nil, s.p10t(c.num, "P", status+ch.name, text))
			}
			msg := c.from(m.Command, status+ch.name, text)
			if tagmsg {
				msg.Params = msg.Params[:1]
			}
			line := msg.String()
			for mc, mem := range ch.members {
				if mc == c || (status == "@" && !mem.op) || (status == "+" && !mem.op && !mem.voice) {
					continue
				}
				if tagmsg && !mc.has("message-tags") {
					continue
				}
				mc.sendTagged(mt.forClient(mc), line)
			}
			if c.has("echo-message") && (!tagmsg || c.has("message-tags")) {
				c.sendTagged(mt.forClient(c), line)
			}
			continue
		}

		var to *Client
		if nick, server, ok := strings.Cut(target, "@"); ok {
			// nick@server, as in /msg Q@CServe.example.net: only that user
			// on that server.
			if to = s.clientLocked(nick); to != nil && !strings.EqualFold(to.serverName(), server) {
				to = nil
			}
		} else {
			to = s.clientLocked(target)
		}
		if to == nil || status != "" {
			errorf(irc.ERR_NOSUCHNICK, target, "No such nick")
			continue
		}
		if to != c && !c.checkTarget(to.nick, false, notice) {
			continue
		}
		mt := newMsgTags(c, m.Tags)
		c.deliverLocked(to, m.Command, text, mt)
		if to != c && c.has("echo-message") && (!tagmsg || c.has("message-tags")) {
			echo := c.from(m.Command, target, text)
			if tagmsg {
				echo.Params = echo.Params[:1]
			}
			c.sendTagged(mt.forClient(c), echo.String())
		}
		if !notice && !tagmsg && to.away != "" {
			c.numeric(irc.RPL_AWAY, to.nick, to.away)
		}
	}
}

func (c *Client) handleCprivmsg(m irc.Message) { c.channelMessage(m, false) }
func (c *Client) handleCnotice(m irc.Message)  { c.channelMessage(m, true) }

// channelMessage is CPRIVMSG and CNOTICE ("CPRIVMSG nick #chan :text"):
// ops and voiced users message someone in their channel without using a
// target, as in ircu.
func (c *Client) channelMessage(m irc.Message, notice bool) {
	errorf := func(code string, params ...string) {
		if !notice {
			c.numeric(code, params...)
		}
	}
	if len(m.Params) < 3 || m.Params[2] == "" {
		c.numeric(irc.ERR_NEEDMOREPARAMS, m.Command, "Not enough parameters")
		return
	}
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	to := s.clientLocked(m.Params[0])
	ch := s.channelLocked(m.Params[1])
	switch {
	case to == nil:
		errorf(irc.ERR_NOSUCHNICK, m.Params[0], "No such nick")
		return
	case ch == nil:
		errorf(irc.ERR_NOSUCHCHANNEL, m.Params[1], "No such channel")
		return
	case ch.statusPrefix(c) == "":
		errorf(irc.ERR_VOICENEEDED, ch.name, "You're neither voiced nor channel operator")
		return
	case ch.members[to] == nil:
		errorf(irc.ERR_USERNOTINCHANNEL, to.nick, ch.name, "They aren't on that channel")
		return
	}
	c.idleSince = time.Now()
	command := "PRIVMSG"
	if notice {
		command = "NOTICE"
	}
	c.deliverLocked(to, command, m.Params[2], newMsgTags(c, m.Tags))
	if !notice && to.away != "" {
		c.numeric(irc.RPL_AWAY, to.nick, to.away)
	}
}

func (c *Client) handleTopic(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := s.channelLocked(m.Params[0])
	if ch == nil {
		c.numeric(irc.ERR_NOSUCHCHANNEL, m.Params[0], "No such channel")
		return
	}
	_, on := ch.members[c]
	if len(m.Params) == 1 {
		if !on && ch.hidden() {
			c.numeric(irc.ERR_NOTONCHANNEL, ch.name, "You're not on that channel")
			return
		}
		if ch.topic == "" {
			c.numeric(irc.RPL_NOTOPIC, ch.name, "No topic is set.")
			return
		}
		c.sendTopicLocked(ch)
		return
	}
	switch {
	case !on:
		c.numeric(irc.ERR_NOTONCHANNEL, ch.name, "You're not on that channel")
		return
	case ch.topicLock && !ch.isOp(c):
		c.numeric(irc.ERR_CHANOPRIVSNEEDED, ch.name, "You're not channel operator")
		return
	}
	ch.topic = truncate(m.Params[1], topicLen)
	ch.topicBy = c.nick
	ch.topicAt = time.Now()
	s.chanToLinks(ch, s.p10t(c.num, "T", ch.name, strconv.FormatInt(ch.created.Unix(), 10),
		strconv.FormatInt(ch.topicAt.Unix(), 10), ch.topic))
	ch.broadcast(c.from("TOPIC", ch.name, ch.topic), nil)
}

func (c *Client) sendTopicLocked(ch *Channel) {
	c.numeric(irc.RPL_TOPIC, ch.name, ch.topic)
	c.numeric(irc.RPL_TOPICWHOTIME, ch.name, ch.topicBy, strconv.FormatInt(ch.topicAt.Unix(), 10))
}

func (c *Client) handleNames(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(m.Params) == 0 || m.Params[0] == "" {
		c.numeric(irc.RPL_ENDOFNAMES, "*", "End of /NAMES list.")
		return
	}
	for _, name := range strings.Split(m.Params[0], ",") {
		if ch := s.channelLocked(name); ch != nil {
			c.sendNamesLocked(ch)
		} else {
			c.numeric(irc.RPL_ENDOFNAMES, name, "End of /NAMES list.")
		}
	}
}

// sendNamesLocked lists a channel's members, several to a line. People
// outside the channel do not see a hidden channel's members, nor
// invisible members.
func (c *Client) sendNamesLocked(ch *Channel) {
	_, on := ch.members[c]
	if on || !ch.hidden() {
		// Room for the names on one line, after ":server 353 nick = #chan :".
		room := maxBodyBytes - 2 - len(c.s.cfg.ServerName) - len(c.nick) - len(ch.name) - 12
		var names []string
		size := 0
		flush := func() {
			if len(names) > 0 {
				c.numeric(irc.RPL_NAMREPLY, ch.symbol(), ch.name, strings.Join(names, " "))
				names, size = nil, 0
			}
		}
		for mc := range ch.members {
			if !on && mc.invisible {
				continue
			}
			n := ch.namesEntry(mc, c)
			if size+len(n)+1 > room {
				flush()
			}
			names = append(names, n)
			size += len(n) + 1
		}
		flush()
	}
	c.numeric(irc.RPL_ENDOFNAMES, ch.name, "End of /NAMES list.")
}

func (c *Client) handleKick(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := s.channelLocked(m.Params[0])
	switch {
	case ch == nil:
		c.numeric(irc.ERR_NOSUCHCHANNEL, m.Params[0], "No such channel")
		return
	case ch.members[c] == nil:
		c.numeric(irc.ERR_NOTONCHANNEL, ch.name, "You're not on that channel")
		return
	case !ch.isOp(c):
		c.numeric(irc.ERR_CHANOPRIVSNEEDED, ch.name, "You're not channel operator")
		return
	}
	reason := c.nick
	if len(m.Params) > 2 && m.Params[2] != "" {
		reason = truncate(m.Params[2], kickLen)
	}
	for i, nick := range strings.Split(m.Params[1], ",") {
		if i >= maxTargets {
			break
		}
		target := s.clientLocked(nick)
		if target == nil || ch.members[target] == nil {
			c.numeric(irc.ERR_USERNOTINCHANNEL, nick, ch.name, "They aren't on that channel")
			continue
		}
		if target.service {
			c.numeric(irc.ERR_ISCHANSERVICE, target.nick, ch.name, "Cannot kick or deop a network service")
			continue
		}
		s.chanToLinks(ch, s.p10t(c.num, "K", ch.name, target.num, reason))
		ch.broadcast(c.from("KICK", ch.name, target.nick, reason), nil)
		s.partLocked(target, ch)
	}
}

func (c *Client) handleInvite(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	target := s.clientLocked(m.Params[0])
	if target == nil {
		c.numeric(irc.ERR_NOSUCHNICK, m.Params[0], "No such nick")
		return
	}
	ch := s.channelLocked(m.Params[1])
	switch {
	case ch == nil:
		c.numeric(irc.ERR_NOSUCHCHANNEL, m.Params[1], "No such channel")
		return
	case ch.members[c] == nil:
		c.numeric(irc.ERR_NOTONCHANNEL, ch.name, "You're not on that channel")
		return
	case ch.members[target] != nil:
		c.numeric(irc.ERR_USERONCHANNEL, target.nick, ch.name, "is already on channel")
		return
	case ch.inviteOnly && !ch.isOp(c):
		c.numeric(irc.ERR_CHANOPRIVSNEEDED, ch.name, "You're not channel operator")
		return
	}
	if !c.checkTarget(target.nick, false, false) {
		return
	}
	// Only an op's invitation gets its user past bans, +i, +k and +l;
	// anyone else's is just a message.
	if ch.isOp(c) {
		target.invites[ch] = struct{}{}
	}
	c.numeric(irc.RPL_INVITING, target.nick, ch.name)
	target.send(c.from("INVITE", target.nick, ch.name))
	s.inviteNotifyLocked(ch, c, target)
	if ch.global() {
		s.toClientLink(target, s.p10(c.num, "I", target.nick, ch.name, strconv.FormatInt(ch.created.Unix(), 10)))
	}
	if target.away != "" {
		c.numeric(irc.RPL_AWAY, target.nick, target.away)
	}
}

func (c *Client) handleList(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()

	minUsers, maxUsers := -1, -1
	var only []string
	if len(m.Params) > 0 && m.Params[0] != "" {
		for _, arg := range strings.Split(m.Params[0], ",") {
			switch {
			case strings.HasPrefix(arg, ">"):
				minUsers, _ = strconv.Atoi(arg[1:])
			case strings.HasPrefix(arg, "<"):
				maxUsers, _ = strconv.Atoi(arg[1:])
			default:
				only = append(only, arg)
			}
		}
	}
	c.numeric(irc.RPL_LISTSTART, "Channel", "Users  Name")
	show := func(ch *Channel) {
		_, on := ch.members[c]
		n := len(ch.members)
		if (ch.hidden() && !on) || (minUsers >= 0 && n <= minUsers) || (maxUsers >= 0 && n >= maxUsers) {
			return
		}
		c.numeric(irc.RPL_LIST, ch.name, strconv.Itoa(n), ch.topic)
	}
	if only != nil {
		for _, name := range only {
			if ch := s.channelLocked(name); ch != nil {
				show(ch)
			}
		}
	} else {
		for _, ch := range s.channels {
			show(ch)
		}
	}
	c.numeric(irc.RPL_LISTEND, "End of /LIST")
}

// ---- channel modes ----

type modeChange struct {
	add  bool
	mode byte
	arg  string
}

func (c *Client) handleChannelMode(m irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := s.channelLocked(m.Params[0])
	if ch == nil {
		c.numeric(irc.ERR_NOSUCHCHANNEL, m.Params[0], "No such channel")
		return
	}
	_, on := ch.members[c]
	if len(m.Params) == 1 {
		modes, params := ch.modes(on)
		c.numeric(irc.RPL_CHANNELMODEIS, append([]string{ch.name, modes}, params...)...)
		c.numeric(irc.RPL_CREATIONTIME, ch.name, strconv.FormatInt(ch.created.Unix(), 10))
		return
	}

	op := ch.isOp(c)
	args := m.Params[2:]
	nextArg := func() (string, bool) {
		if len(args) == 0 {
			return "", false
		}
		a := args[0]
		args = args[1:]
		return a, true
	}

	var changes []modeChange
	add := true
	paramModes := 0
	listedBans, deniedOnce := false, false
	deny := func() {
		if !deniedOnce {
			deniedOnce = true
			if on {
				c.numeric(irc.ERR_CHANOPRIVSNEEDED, ch.name, "You're not channel operator")
			} else {
				c.numeric(irc.ERR_NOTONCHANNEL, ch.name, "You're not on that channel")
			}
		}
	}
	flag := func(field *bool, mode byte) {
		if !op {
			deny()
			return
		}
		if *field != add {
			*field = add
			changes = append(changes, modeChange{add: add, mode: mode})
		}
	}

	for i := 0; i < len(m.Params[1]); i++ {
		mode := m.Params[1][i]
		switch mode {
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
			if add && op && ch.private {
				ch.private = false
				changes = append(changes, modeChange{add: false, mode: 'p'})
			}
			flag(&ch.secret, 's')
		case 'p':
			if add && op && ch.secret {
				ch.secret = false
				changes = append(changes, modeChange{add: false, mode: 's'})
			}
			flag(&ch.private, 'p')

		case 'o', 'v':
			nick, ok := nextArg()
			if !ok {
				continue
			}
			if !op {
				deny()
				continue
			}
			if paramModes++; paramModes > maxModeParams {
				continue
			}
			target := s.clientLocked(nick)
			if target == nil {
				c.numeric(irc.ERR_NOSUCHNICK, nick, "No such nick")
				continue
			}
			mem := ch.members[target]
			if mem == nil {
				c.numeric(irc.ERR_USERNOTINCHANNEL, target.nick, ch.name, "They aren't on that channel")
				continue
			}
			if target.service && mode == 'o' && !add {
				c.numeric(irc.ERR_ISCHANSERVICE, target.nick, ch.name, "Cannot kick or deop a network service")
				continue
			}
			field := &mem.op
			if mode == 'v' {
				field = &mem.voice
			}
			if *field != add {
				*field = add
				changes = append(changes, modeChange{add, mode, target.nick})
			}

		case 'b':
			arg, ok := nextArg()
			if !ok {
				if !listedBans {
					listedBans = true
					c.sendBansLocked(ch)
				}
				continue
			}
			if !op {
				deny()
				continue
			}
			if paramModes++; paramModes > maxModeParams {
				continue
			}
			mask := irc.NormalizeMask(arg)
			if len(mask) > maxBanLen {
				continue
			}
			idx := -1
			for j, b := range ch.bans {
				if irc.Equal(b.mask, mask) {
					idx = j
					break
				}
			}
			switch {
			case add && idx >= 0:
			case add && len(ch.bans) >= maxBans:
				c.numeric(irc.ERR_BANLISTFULL, ch.name, mask, "Channel ban list is full")
			case add:
				ch.bans = append(ch.bans, ban{mask: mask, setBy: c.nick, setAt: time.Now()})
				changes = append(changes, modeChange{true, 'b', mask})
			case idx >= 0:
				mask = ch.bans[idx].mask
				ch.bans = append(ch.bans[:idx], ch.bans[idx+1:]...)
				changes = append(changes, modeChange{false, 'b', mask})
			}

		case 'k':
			arg, ok := nextArg()
			if add && !ok {
				continue
			}
			if !op {
				deny()
				continue
			}
			if paramModes++; paramModes > maxModeParams {
				continue
			}
			if add {
				key := cleanKey(arg)
				if key == "" || key == ch.key {
					continue
				}
				ch.key = key
				changes = append(changes, modeChange{true, 'k', key})
			} else if ch.key != "" {
				changes = append(changes, modeChange{false, 'k', ch.key})
				ch.key = ""
			}

		case 'l':
			if add {
				arg, ok := nextArg()
				if !ok {
					continue
				}
				if !op {
					deny()
					continue
				}
				if paramModes++; paramModes > maxModeParams {
					continue
				}
				n, err := strconv.Atoi(arg)
				if err != nil || n <= 0 || n == ch.limit {
					continue
				}
				ch.limit = n
				changes = append(changes, modeChange{true, 'l', strconv.Itoa(n)})
			} else {
				if !op {
					deny()
					continue
				}
				if ch.limit > 0 {
					ch.limit = 0
					changes = append(changes, modeChange{add: false, mode: 'l'})
				}
			}

		default:
			c.numeric(irc.ERR_UNKNOWNMODE, string(mode), "is unknown mode char to me")
		}
	}

	if len(changes) > 0 {
		ch.broadcast(c.from("MODE", append([]string{ch.name}, formatModes(changes)...)...), nil)
		// To other servers, users are named by numeric.
		net := make([]modeChange, len(changes))
		for i, mc := range changes {
			net[i] = mc
			if mc.mode == 'o' || mc.mode == 'v' {
				if t := s.clientLocked(mc.arg); t != nil {
					net[i].arg = t.num
				}
			}
		}
		for _, line := range s.modeLines(c.num, ch.name, strconv.FormatInt(ch.created.Unix(), 10), net) {
			s.chanToLinks(ch, line)
		}
	}
}

// formatModes builds "+ov-b" and its parameters from a list of changes.
func formatModes(changes []modeChange) []string {
	var b strings.Builder
	var args []string
	sign := byte(0)
	for _, ch := range changes {
		s := byte('-')
		if ch.add {
			s = '+'
		}
		if s != sign {
			b.WriteByte(s)
			sign = s
		}
		b.WriteByte(ch.mode)
		if ch.arg != "" {
			args = append(args, ch.arg)
		}
	}
	return append([]string{b.String()}, args...)
}

func (c *Client) sendBansLocked(ch *Channel) {
	for _, b := range ch.bans {
		c.numeric(irc.RPL_BANLIST, ch.name, b.mask, b.setBy, strconv.FormatInt(b.setAt.Unix(), 10))
	}
	c.numeric(irc.RPL_ENDOFBANLIST, ch.name, "End of Channel Ban List")
}

// cleanKey keeps a channel key printable and without spaces or commas.
func cleanKey(k string) string {
	var b strings.Builder
	for i := 0; i < len(k) && b.Len() < keyLen; i++ {
		if ch := k[i]; ch > ' ' && ch != ',' && ch != ':' && ch < 0x7f {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// deliverLocked sends a PRIVMSG or NOTICE from c to one user, local or on
// another server.
func (c *Client) deliverLocked(to *Client, command, text string, mt *msgTags) {
	if command == "TAGMSG" {
		if to.server == nil && to.has("message-tags") {
			to.sendTagged(mt.forClient(to), c.from(command, to.nick).String())
		}
		return // not carried over P10
	}
	if to.server == nil {
		to.sendTagged(mt.forClient(to), c.from(command, to.nick, text).String())
		return
	}
	token := "P"
	if command == "NOTICE" {
		token = "O"
	}
	c.s.toClientLink(to, c.s.p10t(c.num, token, to.num, text))
}
