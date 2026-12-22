// Package accounts keeps a network's user accounts: names, password
// hashes and client certificate fingerprints, in one JSON file written
// atomically.
//
// One server on a network (its account server) has the Store; the others
// ask it over the network. The Store does not know about IRC beyond the
// rules for names it is given.
package accounts

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lindb88/GhostIRCd/internal/crypt"
)

var (
	ErrExists       = errors.New("account exists")
	ErrNoAccount    = errors.New("no such account")
	ErrBadPassword  = errors.New("wrong password")
	ErrWeakPassword = errors.New("password too short")
	ErrBadPassChars = errors.New("password not allowed")
	ErrBadEmail     = errors.New("invalid email address")
	ErrThrottled    = errors.New("too many failed logins, try again later")
	ErrCertInUse    = errors.New("certificate belongs to another account")
)

const (
	MinPassword = 8
	MaxPassword = 300
	MaxEmail    = 254
	MaxCerts    = 10

	// failLimit wrong passwords within failWindow make an account refuse
	// password logins until the window passes, against guessing from many
	// hosts at once. One host is stopped long before (the server's own
	// limit per host), so it cannot use this to lock the owner out.
	failLimit  = 100
	failWindow = 10 * time.Minute
)

// Account is one stored account.
type Account struct {
	Name       string    `json:"name"`
	Hash       string    `json:"hash"`
	Email      string    `json:"email,omitempty"`
	Registered time.Time `json:"registered"`
	CertFPs    []string  `json:"certfps,omitempty"`
}

type fileFormat struct {
	Version  int        `json:"version"`
	Accounts []*Account `json:"accounts"`
}

// Store is the set of accounts, kept in a file. Its methods are safe for
// concurrent use; Register and Login are slow (they hash) and do not hold
// the lock while hashing.
type Store struct {
	path string
	fold func(string) string // name to its case-folded key

	mu       sync.Mutex
	accounts map[string]*Account
	byCert   map[string]*Account
	fails    map[string][]time.Time
	now      func() time.Time
	hash     func(string) (string, error)
}

// dummyHash is compared against for unknown accounts, so a login takes as
// long whether or not the account exists.
var dummyHash string

func init() {
	dummyHash, _ = crypt.Hash("ghostircd-no-such-account")
}

// Open loads the accounts in path, or starts empty if there is no file.
// fold maps names to the key they are unique by (IRC case mapping).
func Open(path string, fold func(string) string) (*Store, error) {
	s := &Store{
		path: path, fold: fold,
		accounts: map[string]*Account{}, byCert: map[string]*Account{},
		fails: map[string][]time.Time{}, now: time.Now, hash: crypt.Hash,
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var f fileFormat
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("%s: unknown version %d", path, f.Version)
	}
	for _, a := range f.Accounts {
		if a == nil || a.Name == "" || !crypt.Valid(a.Hash) {
			return nil, fmt.Errorf("%s: bad account entry", path)
		}
		key := fold(a.Name)
		if s.accounts[key] != nil {
			return nil, fmt.Errorf("%s: account %s twice", path, a.Name)
		}
		s.accounts[key] = a
		for _, fp := range a.CertFPs {
			s.byCert[fp] = a
		}
	}
	return s, nil
}

// Len is the number of accounts.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.accounts)
}

// CheckPassword says whether a password may be used.
func CheckPassword(pw string) error {
	switch {
	case len(pw) < MinPassword:
		return ErrWeakPassword
	case len(pw) > MaxPassword || !utf8.ValidString(pw) || strings.ContainsAny(pw, "\x00\r\n"):
		return ErrBadPassChars
	}
	return nil
}

// PossiblePassword says whether pw could be an account's password at all.
// One that could not is refused without hashing it: hashing takes longer
// the longer the password is.
func PossiblePassword(pw string) bool { return CheckPassword(pw) == nil }

// checkEmail is deliberately loose: something@domain, no spaces.
func checkEmail(e string) error {
	if e == "" {
		return nil
	}
	at := strings.LastIndexByte(e, '@')
	if len(e) > MaxEmail || at < 1 || at == len(e)-1 || strings.ContainsFunc(e, func(r rune) bool { return r <= ' ' || r == 0x7f || r == ',' || r == ':' }) ||
		!strings.Contains(e[at+1:], ".") {
		return ErrBadEmail
	}
	return nil
}

// Register adds an account, with certfp (if not "") as its first client
// certificate. The name must already be valid for the network.
func (s *Store) Register(name, email, password, certfp string) error {
	if err := CheckPassword(password); err != nil {
		return err
	}
	if err := checkEmail(email); err != nil {
		return err
	}
	key := s.fold(name)
	s.mu.Lock()
	exists := s.accounts[key] != nil
	certTaken := certfp != "" && s.byCert[certfp] != nil
	s.mu.Unlock()
	if exists {
		return ErrExists
	}
	if certTaken {
		certfp = "" // keep the certificate with the account that has it
	}
	hash, err := s.hash(password)
	if err != nil {
		return err
	}
	a := &Account{Name: name, Hash: hash, Email: email, Registered: s.now().UTC().Truncate(time.Second)}
	if certfp != "" {
		a.CertFPs = []string{certfp}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accounts[key] != nil { // registered while we hashed
		return ErrExists
	}
	s.accounts[key] = a
	if certfp != "" && s.byCert[certfp] == nil {
		s.byCert[certfp] = a
	}
	if err := s.saveLocked(); err != nil {
		delete(s.accounts, key)
		if certfp != "" && s.byCert[certfp] == a {
			delete(s.byCert, certfp)
		}
		return err
	}
	return nil
}

// Login checks a password and returns the account's name as registered.
func (s *Store) Login(name, password string) (string, error) {
	if !PossiblePassword(password) {
		return "", ErrBadPassword
	}
	key := s.fold(name)
	s.mu.Lock()
	a := s.accounts[key]
	throttled := s.throttledLocked(key)
	var hash, display string
	if a != nil {
		hash, display = a.Hash, a.Name
	}
	s.mu.Unlock()
	if throttled {
		return "", ErrThrottled
	}
	if a == nil {
		crypt.Verify(dummyHash, password)
		return "", ErrNoAccount
	}
	if !crypt.Verify(hash, password) {
		s.mu.Lock()
		s.fails[key] = append(s.fails[key], s.now())
		s.mu.Unlock()
		return "", ErrBadPassword
	}
	s.mu.Lock()
	delete(s.fails, key)
	s.mu.Unlock()
	return display, nil
}

func (s *Store) throttledLocked(key string) bool {
	cut := s.now().Add(-failWindow)
	recent := s.fails[key][:0]
	for _, t := range s.fails[key] {
		if t.After(cut) {
			recent = append(recent, t)
		}
	}
	if len(recent) == 0 {
		delete(s.fails, key)
		return false
	}
	s.fails[key] = recent
	return len(recent) >= failLimit
}

// ByCert returns the account a client certificate belongs to.
func (s *Store) ByCert(certfp string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.byCert[certfp]; a != nil && certfp != "" {
		return a.Name, nil
	}
	return "", ErrNoAccount
}

// AddCert adds a client certificate to an account.
func (s *Store) AddCert(name, certfp string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[s.fold(name)]
	switch {
	case a == nil:
		return ErrNoAccount
	case s.byCert[certfp] == a:
		return nil
	case s.byCert[certfp] != nil:
		return ErrCertInUse
	case len(a.CertFPs) >= MaxCerts:
		return fmt.Errorf("at most %d certificates", MaxCerts)
	}
	a.CertFPs = append(a.CertFPs, certfp)
	s.byCert[certfp] = a
	if err := s.saveLocked(); err != nil {
		a.CertFPs = a.CertFPs[:len(a.CertFPs)-1]
		delete(s.byCert, certfp)
		return err
	}
	return nil
}

// saveLocked writes every account to a new file and renames it over the
// old one, so a crash leaves one or the other, never half of each. The
// file holds password hashes: only its owner may read it.
func (s *Store) saveLocked() error {
	f := fileFormat{Version: 1}
	for _, a := range s.accounts {
		f.Accounts = append(f.Accounts, a)
	}
	sort.Slice(f.Accounts, func(i, j int) bool { return f.Accounts[i].Name < f.Accounts[j].Name })
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".accounts-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}
