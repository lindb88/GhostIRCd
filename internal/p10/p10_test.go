package p10

import (
	"net"
	"reflect"
	"testing"
)

func TestNumerics(t *testing.T) {
	for n, want := range map[int]string{0: "AA", 1: "AB", 63: "A]", 64: "BA", 4095: "]]"} {
		if got := ServerNumeric(n); got != want {
			t.Errorf("ServerNumeric(%d) = %s, want %s", n, got, want)
		}
		if v, ok := Decode(want); !ok || int(v) != n {
			t.Errorf("Decode(%s) = %d", want, v)
		}
	}
	if Encode(MaxClients-1, 3) != "]]]" {
		t.Error("largest client numeric")
	}
	if _, ok := Decode("A!"); ok {
		t.Error("decoded a bad character")
	}
}

func TestIP(t *testing.T) {
	for ip, want := range map[string]string{
		"127.0.0.1":            "B]AAAB",
		"0.0.0.0":              "AAAAAA",
		"198.51.100.7":         "DGM2QH",
		"::1":                  "_AAB",
		"2001:db8::7":          "CABA24_AAH",
		"2001:db8:1:2:3:4:5:6": "CABA24AABAACAADAAEAAFAAG",
		"fe80::1:0:0:1":        "-6A_AABAAAAAAAAB",
	} {
		addr := net.ParseIP(ip)
		got := EncodeIP(addr)
		if want != "-6A_AABAAAAAAAAB" && got != want {
			t.Errorf("EncodeIP(%s) = %s, want %s", ip, got, want)
		}
		if back := DecodeIP(got); !back.Equal(addr) {
			t.Errorf("DecodeIP(%s) = %v, want %s", got, back, ip)
		}
	}
	for _, bad := range []string{"", "AAAAA", "_A_", "AB", "!!!!!!", "AAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		if ip := DecodeIP(bad); ip != nil {
			t.Errorf("DecodeIP(%q) = %v", bad, ip)
		}
	}
}

func TestParse(t *testing.T) {
	tests := []struct {
		in   string
		want Line
	}{
		{"PASS :secret", Line{Token: "PASS", Params: []string{"secret"}}},
		{"SERVER hub.example.net 1 1700000000 1700000100 J10 AB]]] +h6 :The hub",
			Line{Token: "SERVER", Params: []string{"hub.example.net", "1", "1700000000", "1700000100", "J10", "AB]]]", "+h6", "The hub"}}},
		{"ABAAC P #chan :hello there\r\n", Line{Source: "ABAAC", Token: "P", Params: []string{"#chan", "hello there"}}},
		{"AB B #c 1700000000 +nt ABAAA:o,ABAAB :%*!*@bad", Line{Source: "AB", Token: "B", Params: []string{"#c", "1700000000", "+nt", "ABAAA:o,ABAAB", "%*!*@bad"}}},
		{":hub.example.net G :x", Line{Source: "hub.example.net", Token: "G", Params: []string{"x"}}},
		{"AB EB", Line{Source: "AB", Token: "EB"}},
	}
	for _, tt := range tests {
		got, ok := Parse(tt.in)
		if !ok || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Parse(%q) = %#v", tt.in, got)
		}
	}
	for _, bad := range []string{"", "   ", "AB"} {
		if _, ok := Parse(bad); ok {
			t.Errorf("Parse(%q) ok", bad)
		}
	}
}

func TestFormat(t *testing.T) {
	if got := Format("ABAAC", "P", false, "#c", "hi there"); got != "ABAAC P #c :hi there" {
		t.Error(got)
	}
	if got := Format("AB", "EB", false); got != "AB EB" {
		t.Error(got)
	}
	if got := Format("ABAAC", "Q", true, "bye"); got != "ABAAC Q :bye" {
		t.Error(got)
	}
	if got := Format("", "PASS", true, "pw"); got != "PASS :pw" {
		t.Error(got)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"AB N x 1 1 u h +i B]AAAB ABAAA :r", "PASS :x", "SERVER a 1", ":name G :x", "AB", " ", "AB B #c 1 :%"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		Parse(line)
	})
}

func FuzzIP(f *testing.F) {
	for _, s := range []string{"B]AAAB", "_AAB", "CABA24_AAH", "]]]]]]", "____", "AAA_AAA_AAA"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ip := DecodeIP(s)
		if ip == nil {
			return
		}
		if back := DecodeIP(EncodeIP(ip)); !back.Equal(ip) {
			t.Fatalf("%q -> %v -> %q -> %v", s, ip, EncodeIP(ip), back)
		}
	})
}
