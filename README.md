# GhostIRCd

An IRC server in the spirit of QuakeNet's ircu/snircd, written in Go, with
IPv6 and TLS built in. One static binary, no dependencies outside the Go
standard library, and the same behaviour on Linux, FreeBSD, OpenBSD, NetBSD,
DragonFly and macOS.

**Status:** early. Clients can connect over IPv4, IPv6 and TLS, register, and
change nick and user modes. Channels and messaging come next (see the roadmap
below).

## What works now

- IPv4 and IPv6 listeners, plain and TLS, as many as you like
- TLS 1.2+ from Go's standard library (no OpenSSL/LibreSSL differences
  between systems); the certificate is reloaded on `SIGHUP`, so a renewed
  certificate needs no restart
- Client certificate fingerprints (SHA-256) are recorded, ready for services
  and SASL EXTERNAL
- Registration: `NICK`, `USER`, `CAP` (answered, so modern clients don't
  stall), `PING`/`PONG`, `QUIT`, the welcome numerics and `005`
- `MODE` (user modes `+i`, `+w`), `MOTD`, `LUSERS`, `VERSION`, `TIME`
- ircu rules: rfc1459 case mapping, nick rules, long nicks cut to `NICKLEN`
  (15), `~` before user names (no ident lookup yet)
- Reverse DNS for client hosts, accepted only if it resolves back
- QuakeNet-style protection: at most 5 connections per IP (configurable),
  ircu flood control (2 seconds of lag per command after a 10-second burst,
  "Excess Flood" past the receive queue), send queue limit, ping timeouts
  and a registration timeout
- IPv6 hosts shown safely (`::1` is shown as `0::1`, as in ircu)

## Building

Needs Go 1.22 or later.

```
make                    # or: go build ./cmd/ghostircd
make test
make install            # to /usr/local/bin
make VERSION=0.1.0      # with a version number
```

The Makefile works with both BSD make and GNU make. To build for another
system, set `GOOS` and `GOARCH`, e.g.
`GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/ghostircd`.

## Running

```
cp ghostircd.conf.example /usr/local/etc/ghostircd/ghostircd.conf
cp motd.txt.example /usr/local/etc/ghostircd/motd.txt
ghostircd -t -config /usr/local/etc/ghostircd/ghostircd.conf    # check it
ghostircd -config /usr/local/etc/ghostircd/ghostircd.conf
```

Without `-config`, ghostircd reads `/etc/ghostircd/ghostircd.conf` on
Linux and OpenBSD, `/usr/pkg/etc/ghostircd/ghostircd.conf` on NetBSD, and
`/usr/local/etc/ghostircd/ghostircd.conf` elsewhere. Every setting is
explained in [ghostircd.conf.example](ghostircd.conf.example).

The server stays in the foreground and logs to stderr; the service files
in [contrib/](contrib) run it in the background:

| System | File | Install as |
|---|---|---|
| Linux (systemd) | `contrib/systemd/ghostircd.service` | `/etc/systemd/system/` |
| FreeBSD | `contrib/freebsd/ghostircd` | `/usr/local/etc/rc.d/` |
| OpenBSD | `contrib/openbsd/ghostircd` | `/etc/rc.d/` |
| NetBSD | `contrib/netbsd/ghostircd` | `/etc/rc.d/` |

Run it as its own unprivileged user. Signals: `SIGHUP` reloads the TLS
certificate and the MOTD; `SIGTERM` or `SIGINT` disconnects everyone and
stops.

**IPv4 and IPv6** are listed separately in the config (`0.0.0.0:6667` and
`[::]:6667`). IPv6 listeners only accept IPv6, which is how OpenBSD always
works and is made the same on Linux and the other BSDs.

## Layout

```
cmd/ghostircd/      the program: flags, signals
internal/config/    the config file
internal/irc/       protocol: message parsing, case mapping, masks, numerics
internal/server/    listeners, connections, flood control, commands
contrib/            service files for systemd, FreeBSD, OpenBSD, NetBSD
```

## Roadmap

1. Channels: `JOIN`, `PART`, `PRIVMSG`, `NOTICE`, `TOPIC`, `NAMES`, `KICK`,
   channel modes and bans, `WHO`, `WHOIS`, `AWAY`
2. QuakeNet behaviour: target change limits (numeric 439), `+x` hidden
   hosts for authed users, reconnect throttling
3. Operators: `OPER`, `KILL`, G-lines, server notices
4. Server-to-server links, so several servers form one network, and a
   link for services (a Q-style channel service)
5. IRCv3: SASL (PLAIN and EXTERNAL with client certificates), message tags,
   `server-time`, `account-notify`
6. Ident lookups, connection limits per IPv6 /64, `pledge`/`unveil` on
   OpenBSD and Capsicum on FreeBSD

## Testing with Ghostkit

[Ghostkit](https://github.com/lindb88/Ghostkit) has the client-side rules
(parsing, case mapping, masks) that `internal/irc` follows, and its
`docs/quakenet.md` is the checklist for QuakeNet-compatible behaviour. The
plan is to let its irclab scenarios run against a GhostIRCd server too.

## License

MIT, see [LICENSE](LICENSE).
