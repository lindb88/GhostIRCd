package accounts

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func fastStore(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path, strings.ToLower)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRegisterLoginPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	s := fastStore(t, path)
	if err := s.Register("Alice", "alice@example.com", "correct horse", "ab12"); err != nil {
		t.Fatal(err)
	}
	if err := s.Register("ALICE", "", "another password", ""); !errors.Is(err, ErrExists) {
		t.Errorf("same name, other case: %v", err)
	}
	if name, err := s.Login("alice", "correct horse"); err != nil || name != "Alice" {
		t.Errorf("Login = %q, %v", name, err)
	}
	if _, err := s.Login("alice", "wrong horse!"); !errors.Is(err, ErrBadPassword) {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := s.Login("bob", "whatever1"); !errors.Is(err, ErrNoAccount) {
		t.Errorf("unknown account: %v", err)
	}
	if name, err := s.ByCert("ab12"); err != nil || name != "Alice" {
		t.Errorf("ByCert = %q, %v", name, err)
	}
	if _, err := s.ByCert(""); err == nil {
		t.Error("empty certfp matched")
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v, want 0600", fi.Mode().Perm())
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "correct horse") {
		t.Error("password stored in the clear")
	}

	s2 := fastStore(t, path)
	if name, err := s2.Login("ALICE", "correct horse"); err != nil || name != "Alice" {
		t.Errorf("after reopening: %q, %v", name, err)
	}
	if name, _ := s2.ByCert("ab12"); name != "Alice" {
		t.Errorf("certificate lost on reopening")
	}
}

func TestRegisterRules(t *testing.T) {
	s := fastStore(t, filepath.Join(t.TempDir(), "a.json"))
	for _, tt := range []struct {
		email, pw string
		err       error
	}{
		{"", "short", ErrWeakPassword},
		{"", strings.Repeat("x", MaxPassword+1), ErrBadPassChars},
		{"", "has\nnewline", ErrBadPassChars},
		{"", "nul\x00inside", ErrBadPassChars},
		{"not-an-email", "longenough", ErrBadEmail},
		{"a@b", "longenough", ErrBadEmail},
		{"a b@c.d", "longenough", ErrBadEmail},
	} {
		if err := s.Register("x", tt.email, tt.pw, ""); !errors.Is(err, tt.err) {
			t.Errorf("Register(%q, %q) = %v, want %v", tt.email, tt.pw, err, tt.err)
		}
	}
	if s.Len() != 0 {
		t.Errorf("%d accounts after only refusals", s.Len())
	}
}

func TestLoginThrottle(t *testing.T) {
	s := fastStore(t, filepath.Join(t.TempDir(), "a.json"))
	now := time.Now()
	s.now = func() time.Time { return now }
	s.Register("bob", "", "the password", "")
	for i := 0; i < failLimit; i++ {
		s.Login("bob", "guess number")
	}
	if _, err := s.Login("bob", "the password"); !errors.Is(err, ErrThrottled) {
		t.Errorf("after %d wrong passwords: %v", failLimit, err)
	}
	now = now.Add(failWindow + time.Second)
	if _, err := s.Login("bob", "the password"); err != nil {
		t.Errorf("after the window: %v", err)
	}
}

func TestCerts(t *testing.T) {
	s := fastStore(t, filepath.Join(t.TempDir(), "a.json"))
	s.Register("a", "", "password a", "fp1")
	s.Register("b", "", "password b", "fp1") // the certificate stays with a
	if name, _ := s.ByCert("fp1"); name != "a" {
		t.Errorf("fp1 belongs to %q", name)
	}
	if err := s.AddCert("b", "fp1"); !errors.Is(err, ErrCertInUse) {
		t.Errorf("taking a's certificate: %v", err)
	}
	if err := s.AddCert("b", "fp2"); err != nil {
		t.Fatal(err)
	}
	if name, _ := s.ByCert("fp2"); name != "b" {
		t.Errorf("fp2 belongs to %q", name)
	}
}

func TestConcurrentRegister(t *testing.T) {
	s := fastStore(t, filepath.Join(t.TempDir(), "a.json"))
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.Register("same", "", "a password", "") == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 || s.Len() != 1 {
		t.Errorf("%d registrations of one name succeeded", ok)
	}
}

func TestOpenRejectsBadFiles(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"garbage":  "{",
		"version":  `{"version":2,"accounts":[]}`,
		"nohash":   `{"version":1,"accounts":[{"name":"a","hash":"plain"}]}`,
		"twice":    `{"version":1,"accounts":[{"name":"a","hash":"` + dummyHash + `"},{"name":"A","hash":"` + dummyHash + `"}]}`,
		"nullacct": `{"version":1,"accounts":[null]}`,
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := Open(p, strings.ToLower); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

// Hashing gets slower with length, so a password no account can have is
// refused before it.
func TestImpossiblePasswordIsNotHashed(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "accounts.json"), strings.ToLower)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 1000; i++ {
		if _, err := s.Login("nobody", strings.Repeat("a", MaxPassword+1)); err == nil {
			t.Fatal("logged in")
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("1000 such logins took %v", d)
	}
}
