// Package irc holds the protocol pieces of GhostIRCd: message parsing and
// building, rfc1459 case mapping, wildcard masks and name validation.
package irc

import (
	"errors"
	"sort"
	"strings"
)

// Message is one IRC protocol line.
type Message struct {
	Tags    map[string]string // IRCv3 message tags, nil when there are none
	Source  string            // prefix without the leading ':'
	Command string            // upper case
	Params  []string
}

// ErrEmpty is returned for a line that holds no command.
var ErrEmpty = errors.New("irc: empty message")

// ErrBadCommand is returned for a command that is neither letters nor a
// numeric.
var ErrBadCommand = errors.New("irc: invalid command")

// validCommand reports whether c is a command name: letters, or digits
// (numerics), at most 32 of them.
func validCommand(c string) bool {
	if len(c) > 32 {
		return false
	}
	for i := 0; i < len(c); i++ {
		if !(c[i] >= 'A' && c[i] <= 'Z' || c[i] >= '0' && c[i] <= '9') {
			return false
		}
	}
	return true
}

// Parse parses one line, with or without its trailing CR LF.
func Parse(line string) (Message, error) {
	var m Message
	line = strings.TrimRight(line, "\r\n")

	if strings.HasPrefix(line, "@") {
		sp := strings.IndexByte(line, ' ')
		if sp < 0 {
			return m, ErrEmpty
		}
		m.Tags = parseTags(line[1:sp])
		line = line[sp+1:]
	}
	line = strings.TrimLeft(line, " ")

	if strings.HasPrefix(line, ":") {
		sp := strings.IndexByte(line, ' ')
		if sp < 0 {
			return m, ErrEmpty
		}
		m.Source = line[1:sp]
		line = strings.TrimLeft(line[sp+1:], " ")
	}

	if line == "" || line[0] == ':' {
		return m, ErrEmpty
	}

	for line != "" {
		if m.Command != "" && line[0] == ':' {
			m.Params = append(m.Params, line[1:])
			break
		}
		var tok string
		if sp := strings.IndexByte(line, ' '); sp < 0 {
			tok, line = line, ""
		} else {
			tok, line = line[:sp], strings.TrimLeft(line[sp+1:], " ")
		}
		if m.Command == "" {
			m.Command = strings.ToUpper(tok)
			if !validCommand(m.Command) {
				return m, ErrBadCommand
			}
		} else {
			m.Params = append(m.Params, tok)
		}
	}
	return m, nil
}

// String builds the line without CR LF. The last parameter gets a ':'
// when it needs one; earlier parameters must not contain spaces.
func (m Message) String() string {
	var b strings.Builder
	if len(m.Tags) > 0 {
		keys := make([]string, 0, len(m.Tags))
		for k := range m.Tags {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('@')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(';')
			}
			b.WriteString(k)
			if v := m.Tags[k]; v != "" {
				b.WriteByte('=')
				b.WriteString(escapeTag(v))
			}
		}
		b.WriteByte(' ')
	}
	if m.Source != "" {
		b.WriteByte(':')
		b.WriteString(m.Source)
		b.WriteByte(' ')
	}
	b.WriteString(m.Command)
	for i, p := range m.Params {
		b.WriteByte(' ')
		if i == len(m.Params)-1 && (p == "" || p[0] == ':' || strings.IndexByte(p, ' ') >= 0) {
			b.WriteByte(':')
		}
		b.WriteString(p)
	}
	return b.String()
}

// CleanLine takes the line end off a line as read up to its LF, and any CR
// or NUL inside it. IRC allows neither there, and software that takes a
// lone CR as a line end (many clients and servers do) would read the rest
// as a line of its own.
func CleanLine(line string) string {
	line = strings.TrimRight(line, "\r\n")
	if !strings.ContainsAny(line, "\r\x00") {
		return line
	}
	// Byte by byte: the text need not be UTF-8.
	b := make([]byte, 0, len(line))
	for i := 0; i < len(line); i++ {
		if line[i] != '\r' && line[i] != 0 {
			b = append(b, line[i])
		}
	}
	return string(b)
}

func parseTags(s string) map[string]string {
	tags := make(map[string]string)
	for _, kv := range strings.Split(s, ";") {
		if kv == "" {
			continue
		}
		k, v, _ := strings.Cut(kv, "=")
		tags[k] = unescapeTag(v)
	}
	return tags
}

func unescapeTag(v string) string {
	if strings.IndexByte(v, '\\') < 0 {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i == len(v) {
			break // a lone trailing backslash is dropped
		}
		switch v[i] {
		case ':':
			b.WriteByte(';')
		case 's':
			b.WriteByte(' ')
		case 'r':
			b.WriteByte('\r')
		case 'n':
			b.WriteByte('\n')
		default:
			b.WriteByte(v[i])
		}
	}
	return b.String()
}

var tagEscaper = strings.NewReplacer(`\`, `\\`, ";", `\:`, " ", `\s`, "\r", `\r`, "\n", `\n`)

func escapeTag(v string) string { return tagEscaper.Replace(v) }
