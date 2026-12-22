package irc

import (
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		line string
		want Message
	}{
		{"PING :irc.example.net", Message{Command: "PING", Params: []string{"irc.example.net"}}},
		{"nick Alice", Message{Command: "NICK", Params: []string{"Alice"}}},
		{"USER al 0 * :Alice Liddell\r\n", Message{Command: "USER", Params: []string{"al", "0", "*", "Alice Liddell"}}},
		{":Alice!al@host PRIVMSG #test :hi :) there", Message{Source: "Alice!al@host", Command: "PRIVMSG", Params: []string{"#test", "hi :) there"}}},
		{"PRIVMSG  #a   b", Message{Command: "PRIVMSG", Params: []string{"#a", "b"}}},
		{"PRIVMSG #a :", Message{Command: "PRIVMSG", Params: []string{"#a", ""}}},
		{"@id=1;msg=a\\sb\\:c\\\\;flag :srv NOTICE * :x", Message{
			Tags:    map[string]string{"id": "1", "msg": "a b;c\\", "flag": ""},
			Source:  "srv",
			Command: "NOTICE",
			Params:  []string{"*", "x"},
		}},
	}
	for _, tt := range tests {
		got, err := Parse(tt.line)
		if err != nil {
			t.Errorf("Parse(%q): %v", tt.line, err)
			continue
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Parse(%q) = %#v, want %#v", tt.line, got, tt.want)
		}
	}
}

func TestParseEmpty(t *testing.T) {
	for _, line := range []string{"", "   ", ":source", ":source ", "@a=b", ":only :trailing", " @", "P@SS x", "PRIV\x01MSG x", "@a :s \x02"} {
		if _, err := Parse(line); err == nil {
			t.Errorf("Parse(%q) gave no error", line)
		}
	}
}

func TestStringRoundTrip(t *testing.T) {
	for _, line := range []string{
		":irc.example.net 001 Alice :Welcome to the GhostNet IRC Network, Alice!~al@host",
		"PING :irc.example.net",
		":srv CAP * LS :",
		"@a=x\\sy;b :srv NOTICE Alice ::)",
		"NICK Bob",
	} {
		m, err := Parse(line)
		if err != nil {
			t.Fatal(err)
		}
		if got := m.String(); got != line && got != "PING irc.example.net" {
			t.Errorf("round trip %q gave %q", line, got)
		}
	}
}

func TestFold(t *testing.T) {
	if got := Fold("Bob[Away]\\~"); got != "bob{away}|^" {
		t.Errorf("Fold = %q", got)
	}
	if !Equal("Bob[x]", "BOB{X}") || Equal("bob", "rob") {
		t.Error("Equal is wrong")
	}
}

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern, s string
		want       bool
	}{
		{"*", "", true},
		{"*!*@*", "Alice!al@host.example", true},
		{"*!*@*.example", "Alice!al@host.example", true},
		{"*!*@*.EXAMPLE", "alice!al@host.example", true},
		{"a?ice!*", "Alice!x@y", true},
		{"bob[x]*", "BOB{X}!a@b", true},
		{"*!*@*.net", "Alice!al@host.example", false},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"?", "", false},
	}
	for _, tt := range tests {
		if got := Match(tt.pattern, tt.s); got != tt.want {
			t.Errorf("Match(%q, %q) = %v", tt.pattern, tt.s, got)
		}
	}
}

func TestValidNick(t *testing.T) {
	for _, n := range []string{"Alice", "[x]", "`a", "a-1", "_", "abcdefghijklmno"} {
		if !ValidNick(n, 15) {
			t.Errorf("ValidNick(%q) = false", n)
		}
	}
	for _, n := range []string{"", "1abc", "-a", "a b", "a!b", "a@b", "#chan", "abcdefghijklmnop", "ä"} {
		if ValidNick(n, 15) {
			t.Errorf("ValidNick(%q) = true", n)
		}
	}
}

func TestNormalizeMask(t *testing.T) {
	for in, want := range map[string]string{
		"eve":           "eve!*@*",
		"~eve@host.net": "*!~eve@host.net",
		"*.example.com": "*!*@*.example.com",
		"2001:db8::*":   "*!*@2001:db8::*",
		"eve!x":         "eve!x@*",
		"eve!x@y":       "eve!x@y",
		"!@":            "*!*@*",
		"a!b@c@d":       "a!b@c@d",
		"Nick[away]":    "Nick[away]!*@*",
	} {
		if got := NormalizeMask(in); got != want {
			t.Errorf("NormalizeMask(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidChannel(t *testing.T) {
	for _, n := range []string{"#a", "&local", "#ghost-net", "#ä", "#a:b"} {
		if !ValidChannel(n, 200) {
			t.Errorf("ValidChannel(%q) = false", n)
		}
	}
	for _, n := range []string{"", "#", "a", "#a b", "#a,b", "#a\a", "+a", "#" + string(make([]byte, 200))} {
		if ValidChannel(n, 200) {
			t.Errorf("ValidChannel(%q) = true", n)
		}
	}
}

// FuzzParse checks that no client line makes the parser panic, and that a
// parsed line survives being written out and parsed again.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"PRIVMSG #c :hello", "@a=b;c :src CMD x y :z", ":x", "@", "@ :", "CMD :", "  CMD   a  :b c",
		"@k=\\:\\s\\\\\\ :s P", ":a!b@c NOTICE * :*** x", "\x00\r\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		m, err := Parse(line)
		if err != nil {
			return
		}
		again, err := Parse(m.String())
		if err != nil {
			t.Fatalf("%q parsed, but its String %q does not", line, m.String())
		}
		if again.Command != m.Command {
			t.Fatalf("command %q became %q", m.Command, again.Command)
		}
	})
}

func FuzzMatch(f *testing.F) {
	f.Add("*!*@*.example", "nick!user@host.example")
	f.Add("a*b*c*d*e*f", "aXbXcXdXeXfX")
	f.Fuzz(func(t *testing.T, pattern, s string) {
		Match(pattern, s)
		NormalizeMask(pattern)
		ValidNick(s, 30)
		ValidChannel(s, 200)
	})
}

func TestCleanLine(t *testing.T) {
	for in, want := range map[string]string{
		"PING :x\r\n":            "PING :x",
		"PRIVMSG a :b\rQUIT\r\n": "PRIVMSG a :bQUIT",
		"a\x00b\n":               "ab",
		"caf\xe9\r!\n":           "caf\xe9!", // Latin-1 stays as it is
		"\r\n":                   "",
	} {
		if got := CleanLine(in); got != want {
			t.Errorf("CleanLine(%q) = %q, want %q", in, got, want)
		}
	}
}
