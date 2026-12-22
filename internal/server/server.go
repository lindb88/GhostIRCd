// Package server is the GhostIRCd client server: listeners, connections and
// the commands clients send.
package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lindb88/GhostIRCd/internal/accounts"
	"github.com/lindb88/GhostIRCd/internal/config"
	"github.com/lindb88/GhostIRCd/internal/irc"
	"github.com/lindb88/GhostIRCd/internal/nickres"
	"github.com/lindb88/GhostIRCd/internal/p10"
)

type listener struct {
	ln  net.Listener
	tls bool
}

// Server is a running IRC server.
type Server struct {
	cfg     *config.Config
	log     *log.Logger
	created time.Time

	// Settings REHASH can change; read without Server.mu.
	reserved atomic.Pointer[nickres.Checker]
	opers    atomic.Pointer[[]config.Oper]

	cert atomic.Pointer[tls.Certificate]
	motd atomic.Pointer[[]string]

	mu            sync.Mutex
	clients       map[*Client]struct{}
	nicks         map[string]*Client     // by folded nick
	channels      map[string]*Channel    // by folded name
	hosts         map[string]*hostRecord // by hostKey
	users         int                    // registered clients
	invisible     int
	operCount     int
	glines        []*gline
	localUsers    int
	maxLocalUsers int

	// The network (see network.go).
	numeric     string                 // ours, 2 characters
	servers     map[string]*serverNode // other servers, by numeric
	serverNames map[string]*serverNode // by lower-case name
	numerics    map[string]*Client     // every registered user, local and remote, by numeric
	links       map[*link]struct{}
	connecting  map[string]bool // links being connected to, by name

	// Built-in accounts (accounts.go).
	accounts    *accounts.Store // only on the account server
	acctSem     chan struct{}
	acctPending map[string]*acctPending // requests to the account server, by reqid
	acctSeq     uint64
	regAttempts map[string][]time.Time // REGISTER attempts, by hostKey
	loginFails  map[string][]time.Time // failed SASL logins, by hostKey
	nextClient  int

	pendingLinks       int            // incoming server connections not yet linked
	pendingByHost      map[string]int // the same, by hostKey
	maxPendingLinks    int
	maxPendingPerHost  int
	lastRefusalLog     time.Time
	refusalsSuppressed int

	lastProtoRefusal        time.Time
	protoRefusalsSuppressed int
	lastOversizeLog         atomic.Int64

	linkPing        time.Duration // tests shorten these
	identPort       int           // 0: ident.Port; tests use a fake ident server
	identTimeout    time.Duration // 0: identTimeout
	connectInterval time.Duration
	maxUsers        int

	floodLag      time.Duration // lag added per command; see floodWait
	throttleGrace time.Duration // no reconnect throttling this long after start
	targetDelay   time.Duration // see checkTarget; 0 turns target limits off

	listeners       []listener
	serverListeners []listener
	quit            chan struct{}
	quitOnce        sync.Once
	shutdownReason  string
	wg              sync.WaitGroup
}

// New makes a server from cfg and loads its TLS certificate and MOTD.
func New(cfg *config.Config, logger *log.Logger) (*Server, error) {
	if logger == nil {
		logger = log.New(os.Stderr, "", log.LstdFlags)
	}
	if cfg.HiddenHostSuffix == "" {
		cfg.HiddenHostSuffix = config.DefaultHiddenSuffix(cfg.ServerName)
	}
	s := &Server{
		cfg:      cfg,
		log:      logger,
		created:  time.Now(),
		clients:  make(map[*Client]struct{}),
		nicks:    make(map[string]*Client),
		channels: make(map[string]*Channel),
		hosts:    make(map[string]*hostRecord),

		numeric:     p10.ServerNumeric(max(cfg.Numeric, 0)),
		servers:     make(map[string]*serverNode),
		serverNames: make(map[string]*serverNode),
		numerics:    make(map[string]*Client),
		links:       make(map[*link]struct{}),
		connecting:  make(map[string]bool),

		acctSem:     make(chan struct{}, acctWorkers),
		acctPending: make(map[string]*acctPending),
		regAttempts: make(map[string][]time.Time),
		loginFails:  make(map[string][]time.Time),

		pendingByHost:     make(map[string]int),
		maxPendingLinks:   maxPendingLinks,
		maxPendingPerHost: maxPendingLinksPerHost,
		quit:              make(chan struct{}),
		floodLag:          lagPerCommand,
		throttleGrace:     2 * time.Minute,
		targetDelay:       targetDelay,
	}
	if err := s.apply(cfg); err != nil {
		return nil, err
	}
	if err := s.loadGlines(); err != nil {
		return nil, err
	}
	if cfg.IsAccountServer() {
		store, err := accounts.Open(cfg.AccountFile, irc.Fold)
		if err != nil {
			return nil, fmt.Errorf("accounts: %w", err)
		}
		s.accounts = store
		logger.Printf("account server: %d accounts in %s", store.Len(), cfg.AccountFile)
	}
	return s, nil
}

// Reload (SIGHUP or REHASH) reads the config file again and takes from it
// the operators, the reserved nicks, the MOTD and the TLS certificate.
// Other settings need a restart. Nothing changes if the file has an error.
// New TLS connections use the new certificate; existing ones keep theirs.
func (s *Server) Reload() error {
	cfg := s.cfg
	if s.cfg.Path != "" {
		var err error
		if cfg, err = config.Load(s.cfg.Path); err != nil {
			return err
		}
	}
	return s.apply(cfg)
}

func (s *Server) apply(cfg *config.Config) error {
	var cert *tls.Certificate
	if s.cfg.HasTLS() {
		c, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return fmt.Errorf("loading TLS certificate: %w", err)
		}
		cert = &c
	}
	motd, err := loadMOTD(cfg.MOTDFile)
	if err != nil {
		return err
	}
	if cert != nil {
		s.cert.Store(cert)
	}
	s.motd.Store(&motd)
	opers := cfg.Opers
	s.opers.Store(&opers)
	s.reserved.Store(nickres.New(cfg.BuiltinReservedNicks, s.cfg.Network, cfg.ReservedNicks))
	return nil
}

func loadMOTD(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading MOTD: %w", err)
	}
	text := strings.TrimRight(strings.ReplaceAll(string(data), "\r", ""), "\n")
	if text == "" {
		return nil, nil
	}
	return strings.Split(text, "\n"), nil
}

func (s *Server) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.cert.Load(), nil
		},
		// Ask for, but do not require, a client certificate, so its
		// fingerprint is known (for services and SASL EXTERNAL later).
		ClientAuth: tls.RequestClientCert,
	}
}

// Start opens every listener and starts accepting connections. If one
// listener fails, the ones already open are closed again.
func (s *Server) Start() error {
	for _, l := range s.cfg.Listeners {
		ln, err := net.Listen(l.Network(), l.Address)
		if err != nil {
			for _, open := range s.listeners {
				open.ln.Close()
			}
			s.listeners = nil
			return fmt.Errorf("listen on %s: %w", l.Address, err)
		}
		kind := "plain"
		if l.TLS {
			ln = tls.NewListener(ln, s.tlsConfig())
			kind = "TLS"
		}
		s.listeners = append(s.listeners, listener{ln: ln, tls: l.TLS})
		s.log.Printf("listening on %s (%s)", ln.Addr(), kind)
	}
	for _, l := range s.cfg.ServerListeners {
		ln, err := net.Listen(l.Network(), l.Address)
		if err != nil {
			for _, open := range append(s.listeners, s.serverListeners...) {
				open.ln.Close()
			}
			s.listeners, s.serverListeners = nil, nil
			return fmt.Errorf("listen for servers on %s: %w", l.Address, err)
		}
		kind := "plain"
		if l.TLS {
			ln = tls.NewListener(ln, s.tlsConfig())
			kind = "TLS"
		}
		s.serverListeners = append(s.serverListeners, listener{ln: ln, tls: l.TLS})
		s.log.Printf("listening for servers on %s (%s)", ln.Addr(), kind)
	}
	for _, l := range s.listeners {
		s.wg.Add(1)
		go s.acceptLoop(l)
	}
	for _, l := range s.serverListeners {
		s.wg.Add(1)
		go s.serverAcceptLoop(l)
	}
	for i := range s.cfg.Links {
		if s.cfg.Links[i].AutoConnect {
			s.wg.Add(1)
			go s.autoconnect(&s.cfg.Links[i])
		}
	}
	s.wg.Add(1)
	go s.housekeeping()
	return nil
}

// ServerAddrs returns the addresses listened on for servers.
func (s *Server) ServerAddrs() []net.Addr {
	addrs := make([]net.Addr, len(s.serverListeners))
	for i, l := range s.serverListeners {
		addrs[i] = l.ln.Addr()
	}
	return addrs
}

// Addrs returns the addresses being listened on, in config order.
func (s *Server) Addrs() []net.Addr {
	addrs := make([]net.Addr, len(s.listeners))
	for i, l := range s.listeners {
		addrs[i] = l.ln.Addr()
	}
	return addrs
}

func (s *Server) acceptLoop(l listener) {
	defer s.wg.Done()
	var delay time.Duration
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
			// Out of file descriptors and similar: back off and retry.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			s.log.Printf("accept on %s: %v; retrying in %v", l.ln.Addr(), err, delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		s.addConn(conn, l.tls)
	}
}

func (s *Server) addConn(conn net.Conn, secure bool) {
	ip := remoteIP(conn)
	key := s.hostKey(ip)
	now := time.Now()
	s.mu.Lock()
	select {
	case <-s.quit:
		s.mu.Unlock()
		conn.Close()
		return
	default:
	}
	rec := s.hosts[key]
	if rec == nil {
		rec = &hostRecord{}
		s.hosts[key] = rec
	}

	// Reconnect throttling, as ircu's IPcheck: more than ThrottleCount
	// attempts without a quiet ThrottlePeriod between them are refused.
	// Not in the first minutes after start, when everyone reconnects.
	if now.Sub(rec.lastAttempt) > s.cfg.ThrottlePeriod {
		rec.attempts = 0
	}
	rec.attempts++
	rec.lastAttempt = now
	reject, why := "", ""
	switch {
	case s.cfg.ThrottleCount > 0 && rec.attempts > s.cfg.ThrottleCount && now.Sub(s.created) >= s.throttleGrace:
		reject, why = "ERROR :Your host is trying to (re)connect too fast -- throttled", "throttled"
	case s.cfg.MaxPerIP > 0 && rec.conns >= s.cfg.MaxPerIP:
		reject = fmt.Sprintf("ERROR :Closing Link: [%s] (Too many connections from your host)", ip)
		why = "too many connections"
	}
	if reject != "" {
		s.mu.Unlock()
		s.log.Printf("refused %s (%s): %s", ip, key, why)
		go func() {
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(conn, reject+"\r\n")
			conn.Close()
		}()
		return
	}
	rec.conns++
	c := newClient(s, conn, ip, secure)
	c.hostKey = key
	c.nextTarget = s.startTargets(now, rec)
	s.clients[c] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		c.run()
	}()
}

// Shutdown stops accepting connections, disconnects every client with
// reason, and waits up to ten seconds for them to go.
func (s *Server) Shutdown(reason string) {
	s.quitOnce.Do(func() {
		s.mu.Lock()
		s.shutdownReason = reason
		close(s.quit)
		for l := range s.links {
			l.close(reason)
		}
		s.mu.Unlock()
		for _, l := range append(s.listeners, s.serverListeners...) {
			l.ln.Close()
		}
	})
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		s.log.Print("timed out waiting for clients to disconnect")
	}
}

// changeNickLocked gives nick to c. It fails if another client has it.
func (s *Server) changeNickLocked(c *Client, nick string) bool {
	key := irc.Fold(nick)
	if other, taken := s.nicks[key]; taken && other != c {
		return false
	}
	if c.nick != "" {
		delete(s.nicks, irc.Fold(c.nick))
	}
	s.nicks[key] = c
	c.nick = nick
	return true
}

func (s *Server) markRegistered(c *Client) {
	s.mu.Lock()
	c.registered = true
	c.idleSince = time.Now()
	c.nickTS = time.Now().Unix()
	s.users++
	s.maxUsers = max(s.maxUsers, s.users)
	s.localUsers++
	s.maxLocalUsers = max(s.maxLocalUsers, s.localUsers)
	s.allocNumericLocked(c)
	s.introduceLocked(c)
	s.mu.Unlock()
}

func (s *Server) setInvisible(c *Client, on bool) {
	s.mu.Lock()
	if c.invisible != on {
		c.invisible = on
		if on {
			s.invisible++
		} else {
			s.invisible--
		}
	}
	s.mu.Unlock()
}

// removeClient takes c off the server and tells everyone who shares a
// channel with it that it quit, with reason.
func (s *Server) removeClient(c *Client, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.registered && !c.killedByNetwork {
		s.toLinks(nil, s.p10t(c.num, "Q", reason))
	}
	if c.num != "" && s.numerics[c.num] == c {
		delete(s.numerics, c.num)
	}
	if c.registered && len(c.channels) > 0 {
		quit := irc.Message{Source: c.prefix(), Command: "QUIT", Params: []string{reason}}.String()
		for p := range s.peersLocked(c) {
			p.sendLine(quit)
		}
		for ch := range c.channels {
			s.partLocked(c, ch)
		}
	}
	delete(s.clients, c)
	if c.nick != "" && s.nicks[irc.Fold(c.nick)] == c {
		delete(s.nicks, irc.Fold(c.nick))
	}
	if rec := s.hosts[c.hostKey]; rec != nil {
		rec.conns--
		// Target limits carry over to the next connection from the host,
		// so reconnecting is no way to get new targets.
		if c.nextTarget.After(rec.nextTarget) {
			rec.nextTarget = c.nextTarget
		}
	}
	if c.oper {
		s.operCount--
	}
	if c.registered {
		s.users--
		s.localUsers--
		if c.invisible {
			s.invisible--
		}
	}
}

type stats struct {
	users, invisible, unknown, maxUsers, channels, opers int
	localUsers, maxLocalUsers, servers, links            int
}

func (s *Server) stats() stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return stats{
		users:     s.users,
		invisible: s.invisible,
		unknown:   len(s.clients) - s.localUsers,
		maxUsers:  s.maxUsers,
		channels:  len(s.channels),
		opers:     s.operCount,

		localUsers:    s.localUsers,
		maxLocalUsers: s.maxLocalUsers,
		servers:       len(s.servers),
		links:         len(s.links),
	}
}

// remoteIP is the client's address as a string, IPv4-mapped addresses
// shown as plain IPv4.
func remoteIP(conn net.Conn) string {
	addr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		return host
	}
	if v4 := addr.IP.To4(); v4 != nil {
		return v4.String()
	}
	return addr.IP.String()
}
