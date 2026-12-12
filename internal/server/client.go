package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lindb88/GhostIRCd/internal/ident"
	"github.com/lindb88/GhostIRCd/internal/irc"
)

const (
	maxTagBytes         = 8191     // IRCv3 tags section, including '@' and the space
	maxBodyBytes        = 512      // the rest of the line, including CR LF
	maxDiscard          = 64 << 10 // the most of an overlong line read and discarded before disconnecting
	handshakeTimeout    = 15 * time.Second
	dnsTimeout          = 5 * time.Second
	identTimeout        = 5 * time.Second
	registrationTimeout = 60 * time.Second
	writeTimeout        = 30 * time.Second
	userLen             = 10
	realnameLen         = 50
	hostLen             = 63

	// Flood control in the ircu style: each command adds two seconds (and
	// one more per 120 bytes) to the client's lag; while the lag is more
	// than ten seconds ahead of the clock, input waits. Input that piles up
	// past RecvQ bytes meanwhile ends the connection with "Excess Flood".
	lagPerCommand = 2 * time.Second
	lagBurst      = 10 * time.Second
)

type inLine struct {
	text    string
	tooLong bool
}

// Client is one connection. Fields marked "client goroutine" are only
// changed by the client's own goroutine; where other goroutines read
// them, they are changed while holding Server.mu.
type Client struct {
	s         *Server
	conn      net.Conn
	ip        string
	hostKey   string // see Server.hostKey
	host      string // the host others see: realHost, or the hidden host with +x
	realHost  string // from DNS, or the IP
	secure    bool
	tlsState  tls.ConnectionState
	certFP    string
	connected time.Time

	// The network. server is nil for a local client.
	server          *serverNode
	num             string // 5-character P10 numeric, given at registration
	nickTS          int64  // when the nick was taken, for collisions
	service         bool   // user mode +k: a network service, cannot be kicked or killed
	killedByNetwork bool   // removed by a KILL from another server, which tells the network itself

	// client goroutine. nick, registered, invisible, oper, snotices,
	// wallops, away, channels, invites and idleSince are only changed
	// while holding Server.mu,
	// because other clients' goroutines read them.
	nick           string
	user           string
	realname       string
	ident          string // user name from the client's ident server, or ""
	registered     bool
	invisible      bool
	hidden         bool   // user mode +x
	oper           bool   // user mode +o
	operName       string // the oper line used
	snotices       bool   // user mode +s: server notices (operators only)
	failedOpers    int
	account        string // set by services, once there are any
	away           string
	channels       map[*Channel]struct{}
	invites        map[*Channel]struct{}
	idleSince      time.Time
	wallops        bool
	capNegotiating bool
	caps           map[string]bool          // IRCv3 capabilities enabled (see caps.go)
	label          atomic.Pointer[labelBuf] // replies to a labeled command (see tags.go)

	// Accounts (accounts.go, sasl.go); under s.mu.
	acctBusy   bool // a REGISTER or SASL request is waiting for an answer
	saslMech   string
	saslBuf    strings.Builder
	saslFails  int
	lastActive time.Time
	targets    []string  // recent targets, newest first (see checkTarget)
	nextTarget time.Time // when the next new target is earned
	pingSent   bool
	lag        time.Time

	recvBytes atomic.Int64

	sendMu    sync.Mutex
	sendQ     [][]byte
	sendBytes int
	wake      chan struct{}

	done       chan struct{} // closed when the client is to go
	quitOnce   sync.Once
	quitReason string
	final      chan struct{} // closed when the ERROR line is queued
	writerDone chan struct{}
}

func newClient(s *Server, conn net.Conn, ip string, secure bool) *Client {
	now := time.Now()
	return &Client{
		s:          s,
		conn:       conn,
		ip:         ip,
		host:       displayIP(ip),
		realHost:   displayIP(ip),
		secure:     secure,
		connected:  now,
		lastActive: now,
		channels:   make(map[*Channel]struct{}),
		invites:    make(map[*Channel]struct{}),
		caps:       make(map[string]bool),
		wake:       make(chan struct{}, 1),
		done:       make(chan struct{}),
		final:      make(chan struct{}),
		writerDone: make(chan struct{}),
	}
}

// displayIP makes an address safe to show as a host: an IPv6 address
// starting with ':' would be read as the start of a trailing parameter.
func displayIP(ip string) string {
	if strings.HasPrefix(ip, ":") {
		return "0" + ip
	}
	return ip
}

// quit marks the client to be disconnected with reason. It may be called
// from any goroutine; only the first reason counts.
func (c *Client) quit(reason string) {
	c.quitOnce.Do(func() {
		c.quitReason = reason
		close(c.done)
	})
}

func (c *Client) run() {
	writerStarted := false
	defer func() {
		c.quit("Connection closed")
		c.s.removeClient(c, c.quitReason)
		if writerStarted {
			nick := c.nick
			if nick == "" {
				nick = "*"
			}
			line := fmt.Sprintf("ERROR :Closing Link: %s[%s] (%s)\r\n", nick, c.host, c.quitReason)
			c.sendMu.Lock()
			if c.sendBytes > c.s.cfg.SendQ {
				c.sendQ = nil
			}
			c.sendQ = append(c.sendQ, []byte(line))
			c.sendMu.Unlock()
			close(c.final)
			<-c.writerDone
		}
		c.s.log.Printf("disconnected %s (%s): %s", c.describe(), c.ip, c.quitReason)
		if writerStarted {
			c.lingerClose()
		}
		c.conn.Close()
	}()

	if tc, ok := c.conn.(*tls.Conn); ok {
		ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
		err := tc.HandshakeContext(ctx)
		cancel()
		if err != nil {
			c.quit("TLS handshake failed")
			return
		}
		c.tlsState = tc.ConnectionState()
		if certs := c.tlsState.PeerCertificates; len(certs) > 0 {
			sum := sha256.Sum256(certs[0].Raw)
			c.certFP = hex.EncodeToString(sum[:])
		}
	}

	go c.writer()
	writerStarted = true

	// DNS and ident at the same time; registration waits for both.
	var identDone chan string
	if c.s.cfg.Ident {
		c.notice("AUTH", "*** Checking Ident")
		identDone = make(chan string, 1)
		go func() { identDone <- c.lookupIdent() }()
	}
	if c.s.cfg.ResolveHostnames {
		c.notice("AUTH", "*** Looking up your hostname")
		if host, ok := c.lookupHost(); ok {
			c.host, c.realHost = host, host
			c.notice("AUTH", "*** Found your hostname")
		} else {
			c.notice("AUTH", "*** Couldn't look up your hostname")
		}
	}
	if identDone != nil {
		if c.ident = <-identDone; c.ident != "" {
			c.notice("AUTH", "*** Got ident response")
		} else {
			c.notice("AUTH", "*** No ident response")
		}
	}

	lines := make(chan inLine, 256)
	go c.reader(lines)

	interval := c.s.cfg.PingInterval
	ticker := time.NewTicker(min(max(interval/4, 100*time.Millisecond), 5*time.Second))
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		default:
		}
		select {
		case in, ok := <-lines:
			if !ok {
				return // the reader has called quit
			}
			c.lastActive = time.Now()
			c.pingSent = false
			body, tags := len(in.text), 0
			if strings.HasPrefix(in.text, "@") {
				if sp := strings.IndexByte(in.text, ' '); sp > 0 {
					body, tags = len(in.text)-sp-1, sp+1
				}
			}
			if !c.floodWait(body, tags) {
				return
			}
			c.recvBytes.Add(-int64(len(in.text)))
			if in.tooLong {
				c.numeric(irc.ERR_INPUTTOOLONG, "Input line was too long")
				continue
			}
			c.handleLine(in.text)
		case now := <-ticker.C:
			c.checkTimeouts(now, interval)
		case <-c.s.quit:
			c.quit(c.s.shutdownReason)
		case <-c.done:
			return
		}
	}
}

// floodWait applies the ircu-style lag before a command is handled. It
// returns false if the client went away while waiting.
func (c *Client) floodWait(body, tags int) bool {
	now := time.Now()
	if c.lag.Before(now) {
		c.lag = now
	}
	wait := c.lag.Sub(now) - lagBurst
	if c.s.floodLag == 0 || c.oper {
		return true
	}
	// ircu's charge: 2 seconds a line and 1 per 120 bytes, made for lines
	// of 512 bytes (at most 4 more seconds). IRCv3 tags can add 4094
	// bytes to a valid line, which at that rate would freeze the client
	// for half a minute; they cost 1 second per 1024 bytes instead.
	c.lag = c.lag.Add(c.s.floodLag + time.Duration(body/120)*time.Second + time.Duration(tags/1024)*time.Second)
	if wait <= 0 {
		return true
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-c.done:
		return false
	}
}

func (c *Client) checkTimeouts(now time.Time, interval time.Duration) {
	if !c.registered {
		if now.Sub(c.connected) > registrationTimeout {
			c.quit("Registration timeout")
		}
		return
	}
	idle := now.Sub(c.lastActive)
	switch {
	case c.pingSent && idle > 2*interval:
		c.quit(fmt.Sprintf("Ping timeout: %d seconds", int(idle.Seconds())))
	case !c.pingSent && idle > interval:
		c.sendLine("PING :" + c.s.cfg.ServerName)
		c.pingSent = true
	}
}

func (c *Client) reader(lines chan<- inLine) {
	defer close(lines)
	r := bufio.NewReaderSize(c.conn, maxTagBytes+maxBodyBytes)
	// recvq can never be less than one line of the longest the reader
	// accepts (IRCv3 tags and all): a single valid line must not count as
	// Excess Flood, and an overlong one gets its 417.
	limit := int64(max(c.s.cfg.RecvQ, maxTagBytes+maxBodyBytes))
	for {
		raw, err := r.ReadSlice('\n')
		in := inLine{}
		if errors.Is(err, bufio.ErrBufferFull) {
			// Too long: discard it and answer 417, but only so far. A
			// client that sends more than maxDiscard without a line end is
			// disconnected rather than read without end.
			discarded := len(raw)
			for errors.Is(err, bufio.ErrBufferFull) && discarded <= maxDiscard {
				raw, err = r.ReadSlice('\n')
				discarded += len(raw)
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				c.quit("Input line too long")
				return
			}
			in.tooLong = true
		} else {
			in.text = strings.TrimRight(string(raw), "\r\n")
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.quit("Connection closed")
			} else {
				c.quit("Read error")
			}
			return
		}
		if in.text == "" && !in.tooLong {
			continue
		}
		if c.recvBytes.Add(int64(len(in.text))) > limit {
			c.quit("Excess Flood")
			return
		}
		select {
		case lines <- in:
		case <-c.done:
			return
		default:
			c.quit("Excess Flood")
			return
		}
	}
}

func (c *Client) writer() {
	defer close(c.writerDone)
	for {
		select {
		case <-c.wake:
			if err := c.flush(writeTimeout); err != nil {
				c.quit("Write error")
			}
		case <-c.final:
			c.flush(2 * time.Second)
			return
		}
	}
}

func (c *Client) flush(timeout time.Duration) error {
	c.sendMu.Lock()
	bufs := c.sendQ
	c.sendQ, c.sendBytes = nil, 0
	c.sendMu.Unlock()
	if len(bufs) == 0 {
		return nil
	}
	c.conn.SetWriteDeadline(time.Now().Add(timeout))
	nb := net.Buffers(bufs)
	_, err := nb.WriteTo(c.conn)
	return err
}

// lingerClose ends the connection gently. Closing a socket that still has
// unread input makes the kernel send a reset, which can destroy the
// client's copy of the final ERROR line before it is read (a flooding
// client then never learns why it was dropped). So the write side is shut
// first, and input is read and thrown away for a moment before the close.
func (c *Client) lingerClose() {
	cw, ok := c.conn.(interface{ CloseWrite() error })
	if !ok {
		return
	}
	c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	if cw.CloseWrite() != nil {
		return
	}
	c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	io.Copy(io.Discard, io.LimitReader(c.conn, 64<<10))
}

// sendLine queues one line, without CR LF, for the client.
func (c *Client) sendLine(line string) { c.sendTagged(nil, line) }

// queue puts a finished line (tags and all) on the send queue.
func (c *Client) queue(line string) {
	b := make([]byte, 0, len(line)+2)
	b = append(append(b, line...), '\r', '\n')
	c.sendMu.Lock()
	if c.sendBytes+len(b) > c.s.cfg.SendQ {
		c.sendMu.Unlock()
		c.quit("Max sendQ exceeded")
		return
	}
	c.sendQ = append(c.sendQ, b)
	c.sendBytes += len(b)
	c.sendMu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Client) send(m irc.Message) { c.sendLine(m.String()) }

// numeric sends a numeric reply addressed to the client.
func (c *Client) numeric(code string, params ...string) {
	target := c.nick
	if target == "" {
		target = "*"
	}
	c.send(irc.Message{
		Source:  c.s.cfg.ServerName,
		Command: code,
		Params:  append([]string{target}, params...),
	})
}

func (c *Client) notice(target, text string) {
	c.send(irc.Message{Source: c.s.cfg.ServerName, Command: "NOTICE", Params: []string{target, text}})
}

func (c *Client) prefix() string { return c.nick + "!" + c.user + "@" + c.host }

func (c *Client) describe() string {
	if c.registered {
		return c.prefix()
	}
	if c.nick != "" {
		return c.nick
	}
	return "unregistered"
}

// lookupIdent asks the client's ident server who owns the connection.
// It returns "" unless the answer is a usable IRC user name.
func (c *Client) lookupIdent() string {
	local, ok1 := c.conn.LocalAddr().(*net.TCPAddr)
	remote, ok2 := c.conn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return ""
	}
	port := c.s.identPort
	if port == 0 {
		port = ident.Port
	}
	timeout := c.s.identTimeout
	if timeout == 0 {
		timeout = identTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	user, err := ident.Query(ctx, local, remote, port)
	if err != nil {
		return ""
	}
	// Only a name that is valid as it stands, with nothing cut or
	// dropped: a name altered to fit could pose as someone else's.
	if len(user) > userLen || cleanUser(user, userLen) != user || user[0] == '~' {
		return ""
	}
	return user
}

// lookupHost finds the client's host name by reverse DNS, and accepts it
// only if it resolves back to the client's address.
func (c *Client) lookupHost() (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, c.ip)
	if err != nil || len(names) == 0 {
		return "", false
	}
	name := strings.TrimSuffix(names[0], ".")
	if !validHostname(name) {
		return "", false
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, name)
	if err != nil {
		return "", false
	}
	ip := net.ParseIP(c.ip)
	for _, a := range addrs {
		if a.IP.Equal(ip) {
			return name, true
		}
	}
	return "", false
}

func validHostname(h string) bool {
	if h == "" || len(h) > hostLen || h[0] == '.' || h[0] == '-' {
		return false
	}
	for i := 0; i < len(h); i++ {
		ch := h[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '-') {
			return false
		}
	}
	return true
}
