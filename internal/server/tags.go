package server

import (
	"crypto/rand"
	"encoding/base32"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lindb88/GhostIRCd/internal/irc"
)

// IRCv3 message tags (https://ircv3.net/specs/extensions/message-tags).
//
// A message carries tags of three kinds, and each recipient gets only
// those it asked for:
//   - time (server-time), added for every line in sendTagged;
//   - msgid and the sender's client-only tags (+typing, +draft/reply,
//     +draft/react, ...) on PRIVMSG, NOTICE and TAGMSG, for message-tags;
//   - account, the sender's account, for account-tag.

const (
	// maxClientTagBytes is what a client may send in its tags section,
	// including the '@' and the space, as the spec says.
	maxClientTagBytes = 4094
	maxLabelLen       = 64
)

// msgidPrefix makes message IDs unique across servers and restarts:
// random per process, with a counter after it.
var (
	msgidPrefix = func() string {
		b := make([]byte, 10)
		rand.Read(b)
		return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	}()
	msgidCounter atomic.Uint64
)

func newMsgid() string {
	return msgidPrefix + strconv.FormatUint(msgidCounter.Add(1), 36)
}

// msgTags are the tags of one message from one sender.
type msgTags struct {
	msgid   string
	account string
	client  map[string]string // client-only tags, keys starting with '+'
}

// newMsgTags gives a message from sender (local or remote, or nil for a
// server) a msgid, and keeps the valid client-only tags of in.
func newMsgTags(sender *Client, in map[string]string) *msgTags {
	t := &msgTags{msgid: newMsgid()}
	if sender != nil {
		t.account = sender.account
	}
	for k, v := range in {
		if strings.HasPrefix(k, "+") && validTagKey(k[1:]) {
			if t.client == nil {
				t.client = make(map[string]string)
			}
			t.client[k] = v
		}
	}
	return t
}

// forClient is the tags rc should see.
func (t *msgTags) forClient(rc *Client) map[string]string {
	if t == nil {
		return nil
	}
	var out map[string]string
	set := func(k, v string) {
		if out == nil {
			out = make(map[string]string, 2+len(t.client))
		}
		out[k] = v
	}
	if rc.has("message-tags") {
		set("msgid", t.msgid)
		for k, v := range t.client {
			set(k, v)
		}
	}
	if t.account != "" && rc.has("account-tag") {
		set("account", t.account)
	}
	return out
}

// validTagKey: an optional vendor (a host name) and '/', then letters,
// digits and hyphens.
func validTagKey(k string) bool {
	if vendor, name, ok := strings.Cut(k, "/"); ok {
		if vendor == "" || !validHostname(vendor) {
			return false
		}
		k = name
	}
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		ch := k[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
			return false
		}
	}
	return true
}

// ---- labeled-response ----

// labelBuf collects the replies to one labeled command: lines queued for
// the client by its own goroutine while the command runs. Lines from
// other goroutines (other users' messages) are not replies and go out
// as usual.
type labelBuf struct {
	gid   uint64
	lines []taggedLine
}

type taggedLine struct {
	tags map[string]string
	body string
}

// goid is the current goroutine's id. Only asked when the recipient has
// a labeled command running, so its cost is paid only then.
func goid() uint64 {
	var buf [32]byte
	n := runtime.Stack(buf[:], false)
	s := strings.TrimPrefix(string(buf[:n]), "goroutine ")
	if sp := strings.IndexByte(s, ' '); sp > 0 {
		s = s[:sp]
	}
	id, _ := strconv.ParseUint(s, 10, 64)
	return id
}

// beginLabel starts collecting the replies to a labeled command.
func (c *Client) beginLabel() {
	c.label.Store(&labelBuf{gid: goid()})
}

// endLabel sends the collected replies with the label: none as ACK, one
// with the label, several in a labeled-response batch (or unlabeled
// without batch).
func (c *Client) endLabel(label string) {
	lb := c.label.Swap(nil)
	if lb == nil {
		return
	}
	switch {
	case len(lb.lines) == 0:
		c.sendTagged(map[string]string{"label": label}, irc.Message{Source: c.s.cfg.ServerName, Command: "ACK"}.String())
	case len(lb.lines) == 1:
		c.sendTagged(withTag(lb.lines[0].tags, "label", label), lb.lines[0].body)
	case c.has("batch"):
		id := newBatchID()
		c.sendTagged(map[string]string{"label": label}, irc.Message{Source: c.s.cfg.ServerName, Command: "BATCH", Params: []string{"+" + id, "labeled-response"}}.String())
		for _, l := range lb.lines {
			c.sendTagged(withTag(l.tags, "batch", id), l.body)
		}
		c.sendLine(irc.Message{Source: c.s.cfg.ServerName, Command: "BATCH", Params: []string{"-" + id}}.String())
	default:
		for _, l := range lb.lines {
			c.sendTagged(l.tags, l.body)
		}
	}
}

func withTag(tags map[string]string, k, v string) map[string]string {
	out := make(map[string]string, len(tags)+1)
	for tk, tv := range tags {
		out[tk] = tv
	}
	out[k] = v
	return out
}

var batchCounter atomic.Uint64

func newBatchID() string {
	return "b" + strconv.FormatUint(batchCounter.Add(1), 36)
}

// sendTagged queues body for the client with tags (already chosen for
// this client), adding time for server-time. The 512-byte limit applies
// to body; the tags are separate, as IRCv3 says.
func (c *Client) sendTagged(tags map[string]string, body string) {
	if c.server != nil {
		return // remote: the network is told separately, in P10
	}
	select {
	case <-c.done:
		return
	default:
	}
	if strings.HasPrefix(body, "@") {
		// A line built with its tags in it.
		raw, rest, ok := strings.Cut(body[1:], " ")
		if !ok {
			return
		}
		m, _ := irc.Parse("@" + raw + " X")
		tags, body = mergeTags(tags, m.Tags), rest
	}
	if len(body) > maxBodyBytes-2 {
		body = body[:maxBodyBytes-2]
	}
	if lb := c.label.Load(); lb != nil && lb.gid == goid() {
		lb.lines = append(lb.lines, taggedLine{tags, body})
		return
	}
	if c.has("server-time") {
		if _, ok := tags["time"]; !ok {
			tags = withTag(tags, "time", serverTime(time.Now()))
		}
	}
	line := body
	if len(tags) > 0 {
		prefix := irc.Message{Tags: tags, Command: "X"}.String()
		prefix = prefix[:len(prefix)-1] // "@tags X" without the X
		if len(prefix) > maxTagBytes {
			// Only client tags can make it this long; drop them rather
			// than send a line the client cannot read.
			kept := map[string]string{}
			for k, v := range tags {
				if !strings.HasPrefix(k, "+") {
					kept[k] = v
				}
			}
			prefix = irc.Message{Tags: kept, Command: "X"}.String()
			prefix = prefix[:len(prefix)-1]
		}
		if prefix != "" {
			line = prefix + body
		}
	}
	c.queue(line)
}

func mergeTags(a, b map[string]string) map[string]string {
	if len(a) == 0 {
		return b
	}
	out := withTag(a, "", "")
	delete(out, "")
	for k, v := range b {
		out[k] = v
	}
	return out
}
