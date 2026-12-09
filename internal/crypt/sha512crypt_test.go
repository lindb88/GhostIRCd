package crypt

import (
	"strings"
	"testing"
)

// The test vectors from Drepper's specification.
var vectors = []struct{ salt, key, want string }{
	{"$6$saltstring", "Hello world!",
		"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
	{"$6$rounds=10000$saltstringsaltstring", "Hello world!",
		"$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
	{"$6$rounds=5000$toolongsaltstring", "This is just a test",
		"$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"},
	{"$6$rounds=1400$anotherlongsaltstring", "a very much longer text to encrypt.  This one even stretches over morethan one line.",
		"$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1"},
	{"$6$rounds=77777$short", "we have a short salt string but not a short password",
		"$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0"},
	{"$6$rounds=123456$asaltof16chars..", "a short string",
		"$6$rounds=123456$asaltof16chars..$BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwcelCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1"},
	{"$6$rounds=10$roundstoolow", "the minimum number is still observed",
		"$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX."},
}

func TestVectors(t *testing.T) {
	for _, v := range vectors {
		salt, rounds, custom, err := parse(v.salt + "$")
		if err != nil {
			t.Fatal(err)
		}
		if got := crypt([]byte(v.key), salt, rounds, custom); got != v.want {
			t.Errorf("crypt(%q, %q)\n got  %s\n want %s", v.key, v.salt, got, v.want)
		}
		if !Verify(v.want, v.key) {
			t.Errorf("Verify failed for %s", v.want)
		}
		if Verify(v.want, v.key+"x") {
			t.Errorf("Verify accepted a wrong password for %s", v.want)
		}
	}
}

func TestHash(t *testing.T) {
	h, err := Hash("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$6$rounds=100000$") || !Valid(h) {
		t.Errorf("Hash gave %q", h)
	}
	if !Verify(h, "correct horse battery staple") || Verify(h, "Correct horse battery staple") {
		t.Error("Verify of a new hash is wrong")
	}
	h2, _ := Hash("correct horse battery staple")
	if h == h2 {
		t.Error("two hashes share a salt")
	}
}

func TestInvalid(t *testing.T) {
	for _, h := range []string{"", "plain", "$1$md5$abc", "$6$rounds=x$salt$abc", "$6$salt$short"} {
		if Valid(h) {
			t.Errorf("Valid(%q)", h)
		}
		if Verify(h, "") {
			t.Errorf("Verify(%q) accepted", h)
		}
	}
}
