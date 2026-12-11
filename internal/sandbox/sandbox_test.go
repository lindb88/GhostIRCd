package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPaths(t *testing.T) {
	dir := t.TempDir()
	etc := filepath.Join(dir, "etc")
	live := filepath.Join(dir, "le", "live")
	archive := filepath.Join(dir, "le", "archive")
	data := filepath.Join(dir, "data")
	for _, d := range []string{etc, live, archive, data} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(filepath.Join(archive, "cert1.pem"), nil, 0o644)
	os.Symlink(filepath.Join(archive, "cert1.pem"), filepath.Join(live, "cert.pem"))

	p := Paths(
		[]string{filepath.Join(etc, "ghostircd.conf"), filepath.Join(etc, "motd.txt"), filepath.Join(live, "cert.pem"), ""},
		[]string{filepath.Join(data, "glines")},
	)
	got := map[string]string{}
	for _, r := range p.Rules {
		got[r.Path] = r.Perm
	}
	realArchive, _ := filepath.EvalSymlinks(archive)
	for path, perm := range map[string]string{etc: "r", live: "r", realArchive: "r", data: "rwc"} {
		if got[path] != perm {
			t.Errorf("%s: %q, want %q (rules %v)", path, got[path], perm, p.Rules)
		}
	}
	for path := range got {
		if path == dir || path == "/" || path == "" {
			t.Errorf("unveils too much: %q", path)
		}
	}
	if p.Promises() != "stdio rpath inet dns wpath cpath" {
		t.Errorf("promises = %q", p.Promises())
	}
	if p := Paths([]string{filepath.Join(etc, "x")}, nil); p.Promises() != "stdio rpath inet dns" {
		t.Errorf("promises without a G-line file = %q", p.Promises())
	}
}
