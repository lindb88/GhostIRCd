// Package p10 holds the wire format of ircu's P10 server protocol, as used
// by Undernet, QuakeNet (snircd) and services such as newserv, Atheme and
// srvx: base64 numerics, encoded IP addresses, and lines.
//
// A server has a 2-character numeric ("AB"), a client the server's numeric
// and 3 more ("ABAAC"). Lines between linked servers start with the
// numeric of their source and a short token: "ABAAC P #chan :hello".
package p10

import (
	"net"
	"strings"
)

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]"

var decodeTable = func() (t [256]int8) {
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(alphabet); i++ {
		t[alphabet[i]] = int8(i)
	}
	return t
}()

// Encode writes n in P10 base64, width characters long.
func Encode(n uint64, width int) string {
	b := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		b[i] = alphabet[n&63]
		n >>= 6
	}
	return string(b)
}

// Decode reads a P10 base64 number.
func Decode(s string) (uint64, bool) {
	if s == "" || len(s) > 10 {
		return 0, false
	}
	var n uint64
	for i := 0; i < len(s); i++ {
		v := decodeTable[s[i]]
		if v < 0 {
			return 0, false
		}
		n = n<<6 | uint64(v)
	}
	return n, true
}

// ValidServerNumeric reports whether s is a 2-character server numeric.
func ValidServerNumeric(s string) bool {
	_, ok := Decode(s)
	return ok && len(s) == 2
}

// ValidClientNumeric reports whether s is a 5-character client numeric.
func ValidClientNumeric(s string) bool {
	_, ok := Decode(s)
	return ok && len(s) == 5
}

// ValidServerName reports whether name can be a server's name: a host
// name with at least one dot, at most 63 characters, without wildcards.
func ValidServerName(name string) bool {
	if len(name) == 0 || len(name) > 63 || !strings.Contains(name, ".") || name[0] == '.' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// MaxServerNumeric is the largest 2-character server numeric.
const MaxServerNumeric = 64*64 - 1

// MaxClients is the largest number of clients one server can number (the
// 3-character part of a client numeric).
const MaxClients = 64 * 64 * 64

// ServerNumeric is the numeric for server number n (0 to 4095).
func ServerNumeric(n int) string { return Encode(uint64(n), 2) }

// EncodeIP writes an address as P10 does in N lines: 6 characters for
// IPv4, 3 per 16-bit group for IPv6 with the longest run of zero groups
// written as "_".
func EncodeIP(ip net.IP) string {
	if ip == nil {
		return "AAAAAA"
	}
	if v4 := ip.To4(); v4 != nil {
		return Encode(uint64(v4[0])<<24|uint64(v4[1])<<16|uint64(v4[2])<<8|uint64(v4[3]), 6)
	}
	ip = ip.To16()
	var g [8]uint64
	for i := range g {
		g[i] = uint64(ip[2*i])<<8 | uint64(ip[2*i+1])
	}
	bestStart, bestLen := -1, 1
	for i := 0; i < 8; {
		if g[i] != 0 {
			i++
			continue
		}
		j := i
		for j < 8 && g[j] == 0 {
			j++
		}
		if j-i > bestLen {
			bestStart, bestLen = i, j-i
		}
		i = j
	}
	var b strings.Builder
	for i := 0; i < 8; i++ {
		if i == bestStart {
			b.WriteByte('_')
			i += bestLen - 1
			continue
		}
		b.WriteString(Encode(g[i], 3))
	}
	return b.String()
}

// DecodeIP reads an address written by EncodeIP. It returns nil for
// something it cannot read.
func DecodeIP(s string) net.IP {
	if len(s) == 6 && !strings.Contains(s, "_") {
		n, ok := Decode(s)
		if !ok {
			return nil
		}
		return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).To4()
	}
	var groups []uint64
	zeroAt := -1
	for i := 0; i < len(s); {
		if s[i] == '_' {
			if zeroAt >= 0 {
				return nil
			}
			zeroAt = len(groups)
			i++
			continue
		}
		if i+3 > len(s) {
			return nil
		}
		n, ok := Decode(s[i : i+3])
		if !ok || n > 0xffff {
			return nil
		}
		groups = append(groups, n)
		i += 3
	}
	if len(groups) > 8 || (zeroAt < 0 && len(groups) != 8) {
		return nil
	}
	if zeroAt >= 0 {
		full := make([]uint64, 0, 8)
		full = append(full, groups[:zeroAt]...)
		for len(full)+len(groups)-zeroAt < 8 {
			full = append(full, 0)
		}
		groups = append(full, groups[zeroAt:]...)
	}
	ip := make(net.IP, 16)
	for i, g := range groups {
		ip[2*i], ip[2*i+1] = byte(g>>8), byte(g)
	}
	return ip
}

// Line is one P10 line. Source is empty for the handshake (PASS, SERVER,
// ERROR), which carries no source.
type Line struct {
	Source string
	Token  string
	Params []string
}

var noSource = map[string]bool{"PASS": true, "SERVER": true, "ERROR": true}

// Parse reads one line. A source written ":name" (the old form) is taken
// without its colon.
func Parse(line string) (Line, bool) {
	line = strings.TrimRight(line, "\r\n")
	var l Line
	var words []string
	for line != "" {
		line = strings.TrimLeft(line, " ")
		if line == "" {
			break
		}
		if line[0] == ':' && len(words) >= 1 {
			words = append(words, line[1:])
			break
		}
		w := line
		if sp := strings.IndexByte(line, ' '); sp >= 0 {
			w, line = line[:sp], line[sp+1:]
		} else {
			line = ""
		}
		words = append(words, w)
	}
	if len(words) == 0 {
		return l, false
	}
	if noSource[strings.ToUpper(words[0])] {
		l.Token = strings.ToUpper(words[0])
		if len(words) > 1 {
			l.Params = words[1:]
		}
		return l, true
	}
	if len(words) < 2 {
		return l, false
	}
	l.Source = strings.TrimPrefix(words[0], ":")
	l.Token = words[1]
	if len(words) > 2 {
		l.Params = words[2:]
	}
	return l, true
}

// Format builds a line. The last parameter is written as a trailing
// parameter (with ':') when it is empty, starts with ':' or holds a space,
// or when trailing is set.
func Format(source, token string, trailing bool, params ...string) string {
	var b strings.Builder
	if source != "" {
		b.WriteString(source)
		b.WriteByte(' ')
	}
	b.WriteString(token)
	for i, p := range params {
		b.WriteByte(' ')
		if i == len(params)-1 && (trailing || p == "" || p[0] == ':' || strings.IndexByte(p, ' ') >= 0) {
			b.WriteByte(':')
		}
		b.WriteString(p)
	}
	return b.String()
}
