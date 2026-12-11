// Package sandbox restricts what the running server may do, where the
// operating system offers a way to: pledge(2) and unveil(2) on OpenBSD.
// Elsewhere Apply does nothing and Supported is false.
//
// It is applied once, after the listeners are open and the configuration,
// certificates and MOTD are loaded, so the server keeps every power it
// needs to run, rehash and link, and loses the rest: running programs,
// and reading or writing files outside the directories it uses.
package sandbox

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Rule allows a path: Perm is unveil's, a combination of r (read), w
// (write), c (create and remove) and x (execute).
type Rule struct {
	Path string
	Perm string
}

// Policy is what the server may still do.
type Policy struct {
	Rules []Rule
	// Write allows creating, replacing and removing files (in the paths
	// that allow it), for the G-line file.
	Write bool
}

// systemFiles are read by Go's resolver, TLS, time and network code.
var systemFiles = []string{
	"/etc/resolv.conf",
	"/etc/hosts",
	"/etc/services",
	"/etc/protocols",
	"/etc/ssl",            // CA certificates, for TLS links verified without certfp
	"/etc/localtime",      // log timestamps
	"/usr/share/zoneinfo", // time zones
}

// Paths gathers the rules for a server's files. readFiles are read, and
// may be replaced (a renewed certificate, an edited MOTD), so their
// directories are allowed, as are those of the targets of any symbolic
// links (certbot's live/ links into archive/). writeFiles are written by
// replacing them, so their directories get rwc.
func Paths(readFiles, writeFiles []string) Policy {
	perms := map[string]string{}
	add := func(path, perm string) {
		if path == "" {
			return
		}
		if abs, err := filepath.Abs(path); err == nil {
			path = abs
		}
		for _, ch := range perm {
			if !strings.ContainsRune(perms[path], ch) {
				perms[path] += string(ch)
			}
		}
	}
	dirsOf := func(file string) []string {
		dirs := []string{filepath.Dir(file)}
		if real, err := filepath.EvalSymlinks(file); err == nil && filepath.Dir(real) != filepath.Dir(file) {
			dirs = append(dirs, filepath.Dir(real))
		}
		return dirs
	}
	for _, f := range readFiles {
		if f == "" {
			continue
		}
		for _, d := range dirsOf(f) {
			add(d, "r")
		}
	}
	var p Policy
	for _, f := range writeFiles {
		if f == "" {
			continue
		}
		p.Write = true
		for _, d := range dirsOf(f) {
			add(d, "rwc")
		}
	}
	for _, f := range systemFiles {
		if _, err := os.Stat(f); err == nil {
			add(f, "r")
		}
	}
	for path, perm := range perms {
		p.Rules = append(p.Rules, Rule{path, perm})
	}
	sort.Slice(p.Rules, func(i, j int) bool { return p.Rules[i].Path < p.Rules[j].Path })
	return p
}

// Promises are the pledge promises for p: the network (listening,
// accepting, outgoing links and ident), DNS, reading files, and with
// p.Write creating and replacing them.
func (p Policy) Promises() string {
	promises := "stdio rpath inet dns"
	if p.Write {
		promises += " wpath cpath"
	}
	return promises
}
