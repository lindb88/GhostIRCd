// Package crypt implements SHA-512 crypt ("$6$"), the password hash of
// glibc's crypt(3) and mkpasswd -m sha-512, as specified by Ulrich Drepper
// in "Unix crypt using SHA-256 and SHA-512". It needs only the Go standard
// library, so it works the same on every system GhostIRCd runs on.
package crypt

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"strconv"
	"strings"
)

const (
	prefix        = "$6$"
	roundsPrefix  = "rounds="
	defaultRounds = 5000
	minRounds     = 1000
	maxRounds     = 999999999
	maxSaltLen    = 16

	// NewRounds is used by Hash: slow enough to make guessing expensive,
	// fast enough (a few milliseconds) for an OPER command.
	NewRounds = 100000
)

const alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// ErrFormat is returned for a string that is not a SHA-512 crypt hash.
var ErrFormat = errors.New("crypt: not a SHA-512 crypt ($6$) hash")

// Hash hashes password with a new random salt and NewRounds rounds.
func Hash(password string) (string, error) {
	raw := make([]byte, maxSaltLen)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	salt := make([]byte, maxSaltLen)
	for i, b := range raw {
		salt[i] = alphabet[int(b)%len(alphabet)]
	}
	return crypt([]byte(password), salt, NewRounds, true), nil
}

// Verify reports whether password matches hash, in constant time.
func Verify(hash, password string) bool {
	salt, rounds, custom, err := parse(hash)
	if err != nil {
		return false
	}
	got := crypt([]byte(password), salt, rounds, custom)
	return subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1
}

// Valid reports whether hash looks like a SHA-512 crypt hash.
func Valid(hash string) bool {
	_, _, _, err := parse(hash)
	if err != nil {
		return false
	}
	i := strings.LastIndexByte(hash, '$')
	return len(hash)-i-1 == 86
}

func parse(hash string) (salt []byte, rounds int, custom bool, err error) {
	if !strings.HasPrefix(hash, prefix) {
		return nil, 0, false, ErrFormat
	}
	rest := hash[len(prefix):]
	rounds = defaultRounds
	if strings.HasPrefix(rest, roundsPrefix) {
		r, after, ok := strings.Cut(rest[len(roundsPrefix):], "$")
		n, convErr := strconv.Atoi(r)
		if !ok || convErr != nil {
			return nil, 0, false, ErrFormat
		}
		rounds = min(max(n, minRounds), maxRounds)
		custom = true
		rest = after
	}
	s, _, _ := strings.Cut(rest, "$")
	if len(s) > maxSaltLen {
		s = s[:maxSaltLen]
	}
	return []byte(s), rounds, custom, nil
}

// crypt is the algorithm from Drepper's specification, step by step.
func crypt(key, salt []byte, rounds int, custom bool) string {
	if len(salt) > maxSaltLen {
		salt = salt[:maxSaltLen]
	}

	// Digest B: key, salt, key.
	b := sha512.New()
	b.Write(key)
	b.Write(salt)
	b.Write(key)
	sumB := b.Sum(nil)

	// Digest A: key, salt, then B for the key's length, then B or the key
	// for each bit of the key's length.
	a := sha512.New()
	a.Write(key)
	a.Write(salt)
	n := len(key)
	for ; n > 64; n -= 64 {
		a.Write(sumB)
	}
	a.Write(sumB[:n])
	for n = len(key); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(sumB)
		} else {
			a.Write(key)
		}
	}
	sumA := a.Sum(nil)

	// Byte sequence P: the digest of the key repeated, cut to the key's length.
	dp := sha512.New()
	for i := 0; i < len(key); i++ {
		dp.Write(key)
	}
	p := repeatTo(dp.Sum(nil), len(key))

	// Byte sequence S: the digest of the salt repeated 16+A[0] times, cut
	// to the salt's length.
	ds := sha512.New()
	for i := 0; i < 16+int(sumA[0]); i++ {
		ds.Write(salt)
	}
	s := repeatTo(ds.Sum(nil), len(salt))

	// The rounds.
	c := sumA
	for r := 0; r < rounds; r++ {
		h := sha512.New()
		if r&1 != 0 {
			h.Write(p)
		} else {
			h.Write(c)
		}
		if r%3 != 0 {
			h.Write(s)
		}
		if r%7 != 0 {
			h.Write(p)
		}
		if r&1 != 0 {
			h.Write(c)
		} else {
			h.Write(p)
		}
		c = h.Sum(nil)
	}

	var out strings.Builder
	out.WriteString(prefix)
	if custom {
		out.WriteString(roundsPrefix + strconv.Itoa(rounds) + "$")
	}
	out.Write(salt)
	out.WriteByte('$')
	for _, t := range [][3]int{
		{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4},
		{47, 5, 26}, {6, 27, 48}, {28, 49, 7}, {50, 8, 29}, {9, 30, 51},
		{31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35},
		{15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19},
		{62, 20, 41},
	} {
		encode(&out, c[t[0]], c[t[1]], c[t[2]], 4)
	}
	encode(&out, 0, 0, c[63], 2)
	return out.String()
}

func repeatTo(digest []byte, n int) []byte {
	out := make([]byte, 0, n)
	for len(out) < n {
		out = append(out, digest[:min(len(digest), n-len(out))]...)
	}
	return out
}

func encode(out *strings.Builder, b2, b1, b0 byte, n int) {
	w := uint(b2)<<16 | uint(b1)<<8 | uint(b0)
	for i := 0; i < n; i++ {
		out.WriteByte(alphabet[w&0x3f])
		w >>= 6
	}
}
