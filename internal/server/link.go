package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/irc"
	"github.com/lindb88/GhostIRCd/internal/p10"
)

const (
	linkSendQ         = 32 << 20 // bytes queued to a server; a burst can be large
	linkPingInterval  = 60 * time.Second
	linkPingTimeout   = 180 * time.Second
	linkHandshakeTime = 30 * time.Second
	linkDialTimeout   = 15 * time.Second
	connectInterval   = 60 * time.Second

	// P10 lines are at most 512 bytes with CR LF: maxP10Line before it.
	// Lines from servers are held to that (a longer one closes the link),
	// so a line relayed unchanged always fits. Lines GhostIRCd builds fit
	// by construction: free text is shortened (p10t), channel modes are
	// split (modeLines), masks and accounts are capped. send refuses,
	// rather than cuts, anything longer.
	maxP10Line  = 510
	maxLinkLine = maxP10Line + 2

	// Unauthenticated incoming server connections (before a valid
	// SERVER line): each holds three goroutines and a socket for up to
	// linkHandshakeTime, so they are capped, in all and per host.
	maxPendingLinks        = 16
	maxPendingLinksPerHost = 4
)

const (
	linkHandshake = iota
	linkUp
)

// link is a direct connection to another server.
type link struct {
	s        *Server
	conn     net.Conn
	ip       string
	outgoing bool
	conf     *config.Link
	node     *serverNode // the server at the other end, once it said SERVER
	password string      // what it sent in PASS
	tlsOK    bool        // the connection completed a TLS handshake (set before any line is read)
	pending  bool        // counted in Server.pendingLinks; guarded by Server.mu
	hostKey  string      // see Server.hostKey

	// Guarded by Server.mu.
	state      int
	gotBurst   bool
	connected  time.Time
	lastActive time.Time
	pingSent   bool

	sendMu     sync.Mutex
	queue      [][]byte
	queued     int
	wake       chan struct{}
	done       chan struct{}
	closeOnce  sync.Once
	reason     string
	writerDone chan struct{}
}

func (l *link) linked() bool { return l.state == linkUp }

// needsTLS reports whether a link block allows only TLS: tls=yes, or a
// pinned certificate (certfp), which can only be checked over TLS. The
// config parser already turns TLS on for certfp; this holds for links
// set up any other way too.
func needsTLS(conf *config.Link) bool {
	return conf != nil && (conf.TLS || conf.CertFP != "")
}

func (l *link) name() string {
	switch {
	case l.node != nil:
		return l.node.name
	case l.conf != nil:
		return l.conf.Name
	}
	return "[" + l.ip + "]"
}

// send queues one line for the other server.
func (l *link) send(line string) {
	select {
	case <-l.done:
		return
	default:
	}
	if len(line) > maxP10Line {
		// Cutting a line could change what it says (a ban mask, a target,
		// a TS), so it is not sent at all. Lines are built to fit, so this
		// would be a bug: log it.
		l.s.noteBadLine(l.name(), line, fmt.Sprintf("%d bytes long (P10 allows %d)", len(line), maxP10Line))
		return
	}
	if strings.ContainsAny(line, "\r\n\x00") {
		// It would arrive as more than one line. Nothing should get this
		// far with a line end in it, so this is a bug too.
		l.s.noteBadLine(l.name(), line, "with a line end or NUL in it")
		return
	}
	b := append([]byte(line), '\r', '\n')
	l.sendMu.Lock()
	if l.queued+len(b) > linkSendQ {
		l.sendMu.Unlock()
		l.close("Max sendQ exceeded")
		return
	}
	l.queue = append(l.queue, b)
	l.queued += len(b)
	l.sendMu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// close ends the link with reason; any goroutine may call it.
func (l *link) close(reason string) {
	l.closeOnce.Do(func() {
		l.reason = reason
		close(l.done)
	})
}

func (l *link) writer() {
	defer close(l.writerDone)
	flush := func(timeout time.Duration) error {
		l.sendMu.Lock()
		bufs := l.queue
		l.queue, l.queued = nil, 0
		l.sendMu.Unlock()
		if len(bufs) == 0 {
			return nil
		}
		l.conn.SetWriteDeadline(time.Now().Add(timeout))
		nb := net.Buffers(bufs)
		_, err := nb.WriteTo(l.conn)
		return err
	}
	for {
		select {
		case <-l.wake:
			if err := flush(writeTimeout); err != nil {
				l.close("Write error")
			}
		case <-l.done:
			flush(2 * time.Second)
			l.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			io.WriteString(l.conn, "ERROR :Closing link: "+l.reason+"\r\n")
			l.conn.Close()
			return
		}
	}
}

func (s *Server) newLink(conn net.Conn, outgoing bool, conf *config.Link) *link {
	now := time.Now()
	return &link{
		s:          s,
		conn:       conn,
		ip:         remoteIP(conn),
		outgoing:   outgoing,
		conf:       conf,
		connected:  now,
		lastActive: now,
		wake:       make(chan struct{}, 1),
		done:       make(chan struct{}),
		writerDone: make(chan struct{}),
	}
}

// startLink registers a new connection and runs it.
func (s *Server) startLinkLocked(l *link) {
	s.links[l] = struct{}{}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		l.run()
	}()
}

func (l *link) run() {
	s := l.s
	go l.writer()

	if tc, ok := l.conn.(*tls.Conn); ok {
		ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
		err := tc.HandshakeContext(ctx)
		cancel()
		if err != nil {
			l.close("TLS handshake failed: " + err.Error())
		} else {
			l.tlsOK = true
		}
	}
	if l.outgoing {
		// PASS carries the link password: never send it unless the TLS
		// handshake, with its certificate check, has succeeded where TLS
		// is required.
		s.mu.Lock()
		if needsTLS(l.conf) && !l.tlsOK {
			l.close("TLS required for " + l.conf.Name + "; not sending the password")
		} else {
			l.sendHandshake()
		}
		s.mu.Unlock()
	}
	go l.pinger()

	// The buffer holds one line at most: a longer one (or data without a
	// line end) fills it, and the link is closed at once instead of the
	// rest being read and thrown away.
	r := bufio.NewReaderSize(l.conn, maxLinkLine)
	for {
		select {
		case <-l.done:
		default:
			raw, err := r.ReadSlice('\n')
			if errors.Is(err, bufio.ErrBufferFull) ||
				(err == nil && len(strings.TrimRight(string(raw), "\r\n")) > maxP10Line) {
				l.close(fmt.Sprintf("Line too long (P10 allows %d bytes with CR LF)", maxLinkLine))
				break
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					l.close("Connection closed")
				} else {
					l.close("Read error")
				}
				break
			}
			line := irc.CleanLine(string(raw))
			if line == "" {
				continue
			}
			s.mu.Lock()
			l.lastActive = time.Now()
			l.pingSent = false
			l.handleSafely(line)
			s.mu.Unlock()
			continue
		}
		break
	}
	<-l.writerDone
	s.mu.Lock()
	s.linkLostLocked(l)
	s.mu.Unlock()
}

func (l *link) pinger() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-l.done:
			return
		case now := <-t.C:
			l.s.mu.Lock()
			idle := now.Sub(l.lastActive)
			switch {
			case l.state == linkHandshake && now.Sub(l.connected) > linkHandshakeTime:
				l.close("Handshake timeout")
			case l.state == linkUp && l.pingSent && idle > l.s.linkPingTimeout():
				l.close("Ping timeout")
			case l.state == linkUp && !l.pingSent && idle > l.s.linkPingInterval():
				l.send(l.s.p10t(l.s.numeric, "G", l.s.cfg.ServerName))
				l.pingSent = true
			}
			l.s.mu.Unlock()
		}
	}
}

func (s *Server) linkPingInterval() time.Duration {
	if s.linkPing > 0 {
		return s.linkPing
	}
	return linkPingInterval
}

func (s *Server) linkPingTimeout() time.Duration {
	return 3 * s.linkPingInterval()
}

// linkLostLocked cleans up after a link has closed: everything behind it
// leaves the network (a netsplit), and the other servers are told.
func (s *Server) linkLostLocked(l *link) {
	s.releasePendingLocked(l)
	delete(s.links, l)
	if l.conf != nil {
		delete(s.connecting, l.conf.Name)
	}
	if l.state != linkUp || l.node == nil {
		s.log.Printf("link with %s (%s) failed: %s", l.name(), l.ip, l.reason)
		s.snoticeLocked(fmt.Sprintf("Link with %s failed: %s", l.name(), l.reason))
		return
	}
	s.log.Printf("lost link with %s: %s", l.node.name, l.reason)
	s.snoticeLocked(fmt.Sprintf("Net break: %s %s (%s)", s.cfg.ServerName, l.node.name, l.reason))
	s.removeServerLocked(l.node)
	s.toLinks(l, s.p10t(s.numeric, "SQ", l.node.name, "0", l.reason))
}

// ---- handshake ----

func (l *link) sendHandshake() {
	s := l.s
	l.send(s.p10t("", "PASS", l.conf.Password))
	l.send(s.p10t("", "SERVER", s.cfg.ServerName, "1", strconv.FormatInt(s.created.Unix(), 10),
		strconv.FormatInt(time.Now().Unix(), 10), "J10", s.numeric+"]]]", "+h6G", s.cfg.Description))
}

// handleSafely handles a line, and closes the link rather than let a bug
// triggered by what another server sends bring down the whole server.
func (l *link) handleSafely(raw string) {
	defer func() {
		if r := recover(); r != nil {
			l.s.log.Printf("panic handling a line from %s: %v\n%s", l.name(), r, debug.Stack())
			l.close("Protocol error")
		}
	}()
	l.handle(raw)
}

func (l *link) handle(raw string) {
	pl, ok := p10.Parse(raw)
	if !ok {
		return
	}
	if l.state == linkHandshake {
		switch pl.Token {
		case "PASS":
			if len(pl.Params) > 0 {
				l.password = pl.Params[len(pl.Params)-1]
			}
		case "SERVER":
			l.serverLine(pl.Params)
		case "ERROR":
			l.close("ERROR from the other server: " + strings.Join(pl.Params, " "))
		default:
			l.close("Not registered as a server")
		}
		return
	}
	l.s.dispatchLocked(l, pl, raw)
}

func (s *Server) linkConf(name string) *config.Link {
	for i := range s.cfg.Links {
		if strings.EqualFold(s.cfg.Links[i].Name, name) {
			return &s.cfg.Links[i]
		}
	}
	return nil
}

func peerCertFP(conn net.Conn) string {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return ""
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:])
}

func hostAllowed(ip string, hosts []string) bool {
	if len(hosts) == 0 {
		return true
	}
	addr := net.ParseIP(ip)
	for _, h := range hosts {
		if _, n, err := net.ParseCIDR(h); err == nil {
			if addr != nil && n.Contains(addr) {
				return true
			}
		} else if hip := net.ParseIP(h); hip != nil && hip.Equal(addr) {
			return true
		}
	}
	return false
}

// serverLine checks the other server's SERVER line:
// SERVER name hops start linkts J10 NNccc [+flags] :description
func (l *link) serverLine(p []string) {
	s := l.s
	if len(p) < 7 {
		l.close("Bad SERVER line")
		return
	}
	name := strings.ToLower(p[0])
	start, _ := strconv.ParseInt(p[2], 10, 64)
	linkTS, _ := strconv.ParseInt(p[3], 10, 64)
	proto, numcap, desc := p[4], p[5], p[len(p)-1]
	flags := ""
	if len(p) >= 8 && strings.HasPrefix(p[6], "+") {
		flags = p[6]
	}

	conf := s.linkConf(name)
	switch {
	case conf == nil:
		l.close("No link block for " + name)
		return
	case l.outgoing && conf != l.conf:
		l.close("Expected " + l.conf.Name + ", got " + name)
		return
	case needsTLS(conf) && !l.tlsOK:
		// tls=yes (or a pinned certificate) holds both ways: such a server
		// may not link over plaintext, and is told so before we send our
		// own PASS.
		l.close("TLS required for " + name)
		return
	case !l.outgoing && !hostAllowed(l.ip, conf.Hosts):
		l.close("Not allowed to link from " + l.ip)
		return
	case conf.CertFP != "" && peerCertFP(l.conn) != conf.CertFP:
		l.close("TLS certificate does not match")
		return
	case subtle.ConstantTimeCompare([]byte(l.password), []byte(conf.Password)) != 1:
		l.close("Bad password")
		return
	case !(strings.HasPrefix(proto, "J") || strings.HasPrefix(proto, "P")) || !strings.HasSuffix(proto, "10"):
		l.close("Not a P10 server")
		return
	case len(numcap) != 5 || !p10.ValidServerNumeric(numcap[:2]):
		l.close("Bad numeric")
		return
	case !p10.ValidServerName(name):
		l.close("Bad server name")
		return
	}
	numeric := numcap[:2]
	switch {
	case numeric == s.numeric || s.servers[numeric] != nil:
		l.close("Numeric " + numeric + " is already in use")
		return
	case name == strings.ToLower(s.cfg.ServerName) || s.serverByNameLocked(name) != nil:
		l.close("Server " + name + " is already linked")
		return
	}

	node := &serverNode{
		name: name, desc: desc, numeric: numeric, hops: 1, start: start, linkTS: linkTS,
		via: l, uworld: s.isUworld(name), service: strings.Contains(flags, "s"),
		ghost: strings.Contains(flags, "G"),
	}
	s.servers[numeric] = node
	s.serverNames[name] = node
	l.node, l.conf, l.state = node, conf, linkUp
	s.releasePendingLocked(l)
	if !l.outgoing {
		l.sendHandshake()
	}
	s.log.Printf("linked with %s (%s, numeric %s)", name, l.ip, numeric)
	s.snoticeLocked(fmt.Sprintf("Link with %s established", name))
	s.toLinks(l, s.serverIntroLine(node))
	s.sendBurstLocked(l)
}

// serverIntroLine is the S line that tells other servers about node.
func (s *Server) serverIntroLine(n *serverNode) string {
	flags := "+"
	if n.service {
		flags += "s"
	}
	if n.ghost {
		flags += "G"
	}
	return s.p10t(n.uplinkNumeric(s), "S", n.name, strconv.Itoa(n.hops+1), strconv.FormatInt(n.start, 10),
		strconv.FormatInt(n.linkTS, 10), "J10", n.numeric+"]]]", flags, n.desc)
}

// ---- burst ----

// sendBurstLocked tells a newly linked server everything it does not
// know: servers, users, channels, topics, away messages and G-lines,
// then EB (end of burst).
func (s *Server) sendBurstLocked(l *link) {
	var nodes []*serverNode
	for _, n := range s.servers {
		if n.via != l {
			nodes = append(nodes, n)
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].hops < nodes[j].hops })
	for _, n := range nodes {
		l.send(s.serverIntroLine(n))
	}

	for _, c := range s.numerics {
		if !c.registered || (c.server != nil && c.server.via == l) {
			continue
		}
		l.send(s.introLineLocked(c))
		if c.away != "" {
			l.send(s.p10t(c.num, "A", c.away))
		}
	}

	for _, ch := range s.channels {
		if ch.global() {
			s.burstChannelLocked(l, ch)
		}
	}

	now := time.Now()
	for _, g := range s.glines {
		if now.Before(g.expires) {
			l.send(s.glineLine(g, now))
		}
	}
	l.send(s.p10(s.numeric, "EB"))
}

// burstChannelLocked sends one channel as B lines: members with their
// status (sorted so that each status letter is written once), modes and
// bans, then its topic.
func (s *Server) burstChannelLocked(l *link, ch *Channel) {
	type entry struct{ num, status string }
	var entries []entry
	for m, mem := range ch.members {
		if m.server != nil && m.server.via == l {
			continue
		}
		st := ""
		if mem.op {
			st += "o"
		}
		if mem.voice {
			st += "v"
		}
		entries = append(entries, entry{m.num, st})
	}
	if len(entries) == 0 {
		return
	}
	rank := map[string]int{"": 0, "v": 1, "o": 2, "ov": 3}
	sort.Slice(entries, func(i, j int) bool { return rank[entries[i].status] < rank[entries[j].status] })

	// Every line stays within P10's 512 bytes (510 before CR LF): the
	// first carries the modes, further lines repeat only the channel and
	// TS, and bans come last on lines of their own.
	ts := strconv.FormatInt(ch.created.Unix(), 10)
	base := s.numeric + " B " + ch.name + " " + ts
	prefix := base
	if modes, args := ch.modes(true); modes != "+" {
		prefix += " " + strings.Join(append([]string{modes}, args...), " ")
	}

	var members strings.Builder
	last := ""
	for _, e := range entries {
		tok := e.num
		if e.status != last {
			tok += ":" + e.status
		}
		if members.Len() > 0 && len(prefix)+1+members.Len()+1+len(tok) > maxP10Line {
			l.send(prefix + " " + members.String())
			prefix = base
			members.Reset()
			tok = e.num
			if e.status != "" {
				tok += ":" + e.status
			}
		}
		last = e.status
		if members.Len() > 0 {
			members.WriteByte(',')
		}
		members.WriteString(tok)
	}
	l.send(prefix + " " + members.String())

	var bans strings.Builder
	for _, bn := range ch.bans {
		if bans.Len() > 0 && len(base)+3+bans.Len()+1+len(bn.mask) > maxP10Line {
			l.send(base + " :%" + bans.String())
			bans.Reset()
		}
		if bans.Len() > 0 {
			bans.WriteByte(' ')
		}
		bans.WriteString(bn.mask)
	}
	if bans.Len() > 0 {
		l.send(base + " :%" + bans.String())
	}

	if ch.topic != "" {
		l.send(s.p10t(s.numeric, "T", ch.name, ts, strconv.FormatInt(ch.topicAt.Unix(), 10), ch.topic))
	}
}

func (s *Server) glineLine(g *gline, now time.Time) string {
	return s.p10t(s.numeric, "GL", "*", "+"+g.mask, strconv.FormatInt(int64(g.expires.Sub(now).Seconds()), 10),
		strconv.FormatInt(g.setAt.Unix(), 10), strconv.FormatInt(g.expires.Unix(), 10), g.reason)
}

// ---- listening and connecting ----

func (s *Server) serverAcceptLoop(l listener) {
	defer s.wg.Done()
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			select {
			case <-s.quit:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		s.mu.Lock()
		select {
		case <-s.quit:
			s.mu.Unlock()
			conn.Close()
			return
		default:
		}
		ip := remoteIP(conn)
		key := s.hostKey(ip)
		why := ""
		switch {
		case !s.anyLinkAllows(ip):
			why = "no link block allows this address"
		case s.pendingLinks >= s.maxPendingLinks:
			why = "too many server connections being set up"
		case s.pendingByHost[key] >= s.maxPendingPerHost:
			why = "too many server connections from this host"
		}
		if why != "" {
			s.noteLinkRefusalLocked(ip, why)
			s.mu.Unlock()
			conn.Close() // nothing started, nothing to release
			continue
		}
		l := s.newLink(conn, false, nil)
		l.pending, l.hostKey = true, key
		s.pendingLinks++
		s.pendingByHost[key]++
		s.startLinkLocked(l)
		s.mu.Unlock()
	}
}

// anyLinkAllows reports whether some link block lets ip connect: one
// without hosts= (any address), or one whose hosts= lists it. Checked
// when the connection arrives; serverLine checks the matching block again.
func (s *Server) anyLinkAllows(ip string) bool {
	for i := range s.cfg.Links {
		if hostAllowed(ip, s.cfg.Links[i].Hosts) {
			return true
		}
	}
	return false
}

// releasePendingLocked gives back l's place among the pending server
// connections, once: when it links, or when it closes for any reason.
func (s *Server) releasePendingLocked(l *link) {
	if !l.pending {
		return
	}
	l.pending = false
	s.pendingLinks--
	if s.pendingByHost[l.hostKey]--; s.pendingByHost[l.hostKey] <= 0 {
		delete(s.pendingByHost, l.hostKey)
	}
}

// noteLinkRefusalLocked logs a refused server connection, at most once
// every 10 seconds, so a flood of them cannot flood the log.
func (s *Server) noteLinkRefusalLocked(ip, why string) {
	now := time.Now()
	if now.Sub(s.lastRefusalLog) < 10*time.Second {
		s.refusalsSuppressed++
		return
	}
	more := ""
	if s.refusalsSuppressed > 0 {
		more = fmt.Sprintf(" (and %d more refused since the last message)", s.refusalsSuppressed)
	}
	s.log.Printf("refused server connection from %s: %s%s", ip, why, more)
	s.lastRefusalLog, s.refusalsSuppressed = now, 0
}

// connectLink starts a connection to a configured server.
func (s *Server) connectLink(conf *config.Link) error {
	s.mu.Lock()
	switch {
	case s.serverByNameLocked(conf.Name) != nil:
		s.mu.Unlock()
		return fmt.Errorf("%s is already linked", conf.Name)
	case s.connecting[conf.Name]:
		s.mu.Unlock()
		return fmt.Errorf("already connecting to %s", conf.Name)
	case conf.Address == "":
		s.mu.Unlock()
		return fmt.Errorf("%s has no address to connect to", conf.Name)
	}
	s.connecting[conf.Name] = true
	s.mu.Unlock()

	conn, err := net.DialTimeout("tcp", conf.Address, linkDialTimeout)
	if err == nil && needsTLS(conf) {
		host, _, _ := net.SplitHostPort(conf.Address)
		tcfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if cert := s.cert.Load(); cert != nil {
			tcfg.Certificates = []tls.Certificate{*cert}
		}
		if conf.CertFP != "" {
			// Pinned: the fingerprint is the trust, not a CA.
			want := conf.CertFP
			tcfg.InsecureSkipVerify = true
			tcfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("no certificate")
				}
				sum := sha256.Sum256(raw[0])
				if hex.EncodeToString(sum[:]) != want {
					return errors.New("certificate fingerprint does not match certfp")
				}
				return nil
			}
		}
		conn = tls.Client(conn, tcfg)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		delete(s.connecting, conf.Name)
		s.snoticeLocked(fmt.Sprintf("Connecting to %s failed: %v", conf.Name, err))
		return err
	}
	select {
	case <-s.quit:
		conn.Close()
		return errors.New("shutting down")
	default:
	}
	s.startLinkLocked(s.newLink(conn, true, conf))
	return nil
}

// autoconnect keeps a link with autoconnect=yes up.
func (s *Server) autoconnect(conf *config.Link) {
	defer s.wg.Done()
	for {
		s.connectLink(conf)
		t := time.NewTimer(s.connectEvery())
		select {
		case <-s.quit:
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func (s *Server) connectEvery() time.Duration {
	if s.connectInterval > 0 {
		return s.connectInterval
	}
	return connectInterval
}

// ---- operator and user commands ----

func (c *Client) handleLinks(irc.Message) {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	c.numeric(irc.RPL_LINKS, s.cfg.ServerName, s.cfg.ServerName, "0 "+s.cfg.Description)
	var nodes []*serverNode
	for _, n := range s.servers {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].hops != nodes[j].hops {
			return nodes[i].hops < nodes[j].hops
		}
		return nodes[i].name < nodes[j].name
	})
	for _, n := range nodes {
		c.numeric(irc.RPL_LINKS, n.name, n.uplinkName(s), strconv.Itoa(n.hops)+" "+n.desc)
	}
	c.numeric(irc.RPL_ENDOFLINKS, "*", "End of /LINKS list.")
}

func (c *Client) handleConnect(m irc.Message) {
	if !c.requireOper() {
		return
	}
	conf := c.s.linkConf(m.Params[0])
	if conf == nil {
		c.notice(c.nick, "*** No link block for "+m.Params[0])
		return
	}
	c.s.snotice(fmt.Sprintf("%s is connecting to %s", c.nick, conf.Name))
	go func() {
		if err := c.s.connectLink(conf); err != nil {
			c.s.mu.Lock()
			c.notice(c.nick, "*** Connect: "+err.Error())
			c.s.mu.Unlock()
		}
	}()
}

func (c *Client) handleSquit(m irc.Message) {
	if !c.requireOper() {
		return
	}
	reason := c.nick
	if len(m.Params) > 1 && m.Params[1] != "" {
		reason = m.Params[1]
	}
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.serverByNameLocked(m.Params[0])
	if n == nil {
		c.numeric(irc.ERR_NOSUCHSERVER, m.Params[0], "No such server")
		return
	}
	s.snoticeLocked(fmt.Sprintf("%s is removing %s (%s)", c.nick, n.name, reason))
	if n.uplink == nil {
		n.via.close("SQUIT by " + c.nick + ": " + reason)
		return
	}
	// Further away: tell the network, and drop it here.
	s.toLinks(nil, s.p10t(c.num, "SQ", n.name, "0", reason))
	s.removeServerLocked(n)
}
