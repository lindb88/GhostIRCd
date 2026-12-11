package ident

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseReply(t *testing.T) {
	tests := []struct {
		line string
		user string
		err  error
	}{
		{"6193, 23 : USERID : UNIX : stjohns\r\n", "stjohns", nil},
		{"6193,23:USERID:UNIX,US-ASCII:  stjohns  ", "stjohns", nil},
		{"6193 , 23 : USERID : OTHER : a:b", "a:b", nil},
		{"6193, 23 : ERROR : NO-USER", "", ErrNoUser},
		{"6193, 23 : USERID : UNIX :   ", "", ErrNoUser},
		{"6194, 23 : USERID : UNIX : other", "", ErrBadReply}, // another connection
		{"6193, 24 : USERID : UNIX : other", "", ErrBadReply},
		{"6193, 23 : USERID : UNIX", "", ErrBadReply},
		{"6193, 23 : WHATEVER : UNIX : x", "", ErrBadReply},
		{"garbage", "", ErrBadReply},
		{"", "", ErrBadReply},
		{"x, 23 : USERID : UNIX : y", "", ErrBadReply},
	}
	for _, tt := range tests {
		user, err := ParseReply(tt.line, 6193, 23)
		if user != tt.user || !errors.Is(err, tt.err) {
			t.Errorf("ParseReply(%q) = %q, %v; want %q, %v", tt.line, user, err, tt.user, tt.err)
		}
	}
}

func FuzzParseReply(f *testing.F) {
	f.Add("6193, 23 : USERID : UNIX : stjohns")
	f.Add("6193, 23 : ERROR : NO-USER")
	f.Fuzz(func(t *testing.T, line string) {
		user, err := ParseReply(line, 6193, 23)
		if (err == nil) == (user == "") {
			t.Fatalf("ParseReply(%q) = %q, %v", line, user, err)
		}
		if _, err2 := ParseReply(line, 6194, 23); err == nil && err2 == nil {
			t.Fatalf("one reply accepted for two connections: %q", line)
		}
	})
}

// identServer answers queries on 127.0.0.1 with reply(query).
func identServer(t *testing.T, reply func(q string) string) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				q, _ := bufio.NewReader(c).ReadString('\n')
				if r := reply(strings.TrimSpace(q)); r != "" {
					c.Write([]byte(r))
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestQuery(t *testing.T) {
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 6667}
	remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	var got string
	port := identServer(t, func(q string) string {
		got = q
		return q + " : USERID : UNIX : alice\r\n"
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	user, err := Query(ctx, local, remote, port)
	if err != nil || user != "alice" {
		t.Fatalf("Query = %q, %v", user, err)
	}
	if got != "40000 , 6667" {
		t.Errorf("query = %q", got)
	}
}

func TestQueryTimeout(t *testing.T) {
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 6667}
	remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	port := identServer(t, func(string) string { time.Sleep(3 * time.Second); return "" })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Query(ctx, local, remote, port); err == nil {
		t.Fatal("no error from a silent ident server")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v despite the deadline", d)
	}
}
