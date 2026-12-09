package irc

// Fold lowers s by the rfc1459 case mapping, where [ ] \ ~ are the upper case
// of { } | ^. Two nicks are the same when their folded forms are equal.
func Fold(s string) string {
	for i := 0; i < len(s); i++ {
		if foldByte(s[i]) != s[i] {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				b[j] = foldByte(b[j])
			}
			return string(b)
		}
	}
	return s
}

func foldByte(c byte) byte {
	switch {
	case c >= 'A' && c <= 'Z':
		return c + ('a' - 'A')
	case c == '[':
		return '{'
	case c == ']':
		return '}'
	case c == '\\':
		return '|'
	case c == '~':
		return '^'
	}
	return c
}

// Equal compares two names under rfc1459 case mapping.
func Equal(a, b string) bool { return Fold(a) == Fold(b) }

// Match reports whether s matches the wildcard pattern, where * matches any
// run of characters and ? exactly one. Matching is case-insensitive under
// rfc1459, as for bans and other masks.
func Match(pattern, s string) bool {
	p, t := Fold(pattern), Fold(s)
	pi, ti := 0, 0
	star, mark := -1, 0
	for ti < len(t) {
		if pi < len(p) {
			switch c := p[pi]; {
			case c == '*':
				star, mark = pi, ti
				pi++
				continue
			case c == '?' || c == t[ti]:
				pi++
				ti++
				continue
			}
		}
		if star < 0 {
			return false
		}
		pi = star + 1
		mark++
		ti = mark
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// ValidNick checks a nick by the ircu rules: a letter or one of []\`_^{|}
// first, then also digits and '-', at most maxLen bytes.
func ValidNick(nick string, maxLen int) bool {
	if nick == "" || len(nick) > maxLen {
		return false
	}
	for i := 0; i < len(nick); i++ {
		c := nick[i]
		switch {
		case isLetter(c) || isNickSpecial(c):
		case i > 0 && (isDigit(c) || c == '-'):
		default:
			return false
		}
	}
	return true
}

// IsChannel reports whether name looks like a channel name.
func IsChannel(name string) bool {
	return name != "" && (name[0] == '#' || name[0] == '&')
}

func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isDigit(c byte) bool  { return c >= '0' && c <= '9' }

func isNickSpecial(c byte) bool {
	switch c {
	case '[', ']', '\\', '`', '_', '^', '{', '|', '}':
		return true
	}
	return false
}
