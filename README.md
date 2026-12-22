# GhostIRCd

An IRC server in the spirit of QuakeNet's ircu/snircd, written in Go, with
IPv6 and TLS built in. One static binary, no dependencies outside the Go
standard library apart from the Go team's `golang.org/x/sys` (for the
OpenBSD sandbox), and the same behaviour on Linux, FreeBSD, OpenBSD, NetBSD,
DragonFly and macOS.

**Status:** early. A single server is usable, and servers link into a
network with each other and with services over ircu's P10 protocol. The
P10 code is checked against Atheme's P10 source and tested with two
linked servers and replayed Atheme traffic, but not yet with a running
Atheme or newserv: try it on a test network first. See
[docs/services.md](docs/services.md) for setting up services.

## What works now

- IPv4 and IPv6 listeners, plain and TLS, as many as you like
- TLS 1.2+ from Go's standard library (no OpenSSL/LibreSSL differences
  between systems); the certificate is reloaded on `SIGHUP`, so a renewed
  certificate needs no restart
- Client certificate fingerprints (SHA-256) are recorded, ready for services
  and SASL EXTERNAL
- Registration: `NICK`, `USER`, `PING`/`PONG`, `QUIT`, the welcome
  numerics and `005`
- IRCv3 capability negotiation (`CAP LS 302`, `REQ`, `LIST`, `END`) with
  `server-time`, `multi-prefix`, `userhost-in-names`, `extended-join`,
  `away-notify`, `account-notify`, `chghost`, `invite-notify`,
  `echo-message` and `cap-notify`; these work for users on other servers
  and services too
- Built-in accounts, with no services package needed: IRCv3 `REGISTER`
  and SASL login (PLAIN, and EXTERNAL with client certificates), kept by
  one account server and passed to it by the others over TLS links (see
  [docs/accounts.md](docs/accounts.md))
- IRCv3 message tags: `message-tags` (message IDs, and client tags such as
  `+typing`, `+draft/reply` and `+draft/react` for typing indicators,
  replies and reactions), `TAGMSG`, `account-tag`, `batch` and
  `labeled-response`. Message IDs and account tags also cover messages
  from other servers; `TAGMSG` and client tags reach users on the same
  server only, until GhostIRCd servers can pass them to each other
- `MODE` (user modes `+i`, `+w`), `MOTD`, `LUSERS`, `VERSION`, `TIME`
- Channels (`#` and `&`): `JOIN` (with keys, and `JOIN 0`), `PART`,
  `PRIVMSG` and `NOTICE` to channels and nicks (up to 4 targets, and
  `@#chan`/`+#chan` to reach only ops or voices), `TOPIC`, `NAMES`, `KICK`,
  `INVITE`, `LIST` (with `>n`/`<n`)
- Channel modes `o v b k l i m n t s p`; new channels get `+nt` and the
  creator gets ops; bans are written as full masks (`eve` becomes
  `eve!*@*`) and match the host name or the IP; an invitation from
  an op gets past `+i`, `+k`, `+l` and bans; one from anyone else is only a
  message
- `WHO` with ircu's WHOX (`WHO #chan %tnuhaf,123`, numeric 354), which
  QuakeNet bots rely on; `WHOIS`, `AWAY`, `ISON`, `USERHOST`
- Hidden hosts (`+x`): logged-in users will show as
  `account.users.example.net` once there are services, as on QuakeNet;
  until then, and for everyone not logged in, a keyed cloak such as
  `3F2A9C01.77B0E4D2.C1D9A6B3.IP` or `GhostNet-5A1B2C3D.dsl.example.com`.
  Cloaks keep ban ranges usable, bans still match the real host and IP,
  and the real address cannot be found with `WHO`. Optional `+x` for
  everyone on connect. As in ircu, `+x` cannot be removed.
- Reserved nicks: services and staff nicks from QuakeNet, Undernet,
  Libera, OFTC, DALnet, GameSurge and others (NickServ, ChanServ, Q, X,
  W, OperServ, IRCop, Admin, ...), every one-letter nick, anything ending
  in "Serv", the network's own name, and look-alikes (`N1ckServ`,
  `Nick_Serv`, `Q_`, `Q2`, `Adrnin`); more can be added in the config
- Operators: `OPER` with a SHA-512 crypt password (`ghostircd -mkpasswd`
  or `openssl passwd -6`), a TLS client certificate fingerprint, or both,
  limited to given hosts; three failures disconnect, and every failure is
  shown to operators. Operators get `+o` and server notices (`+s`), see
  real hosts and IPs, skip flood control and target limits, and have
  `KILL`, `WALLOPS`, `REHASH` and `GLINE`
- G-lines: `GLINE +user@host 7d :reason`, `GLINE -user@host`, `GLINE`;
  hosts may be wildcards or CIDR ranges, too-broad masks (`*@*`, wider
  than /16 or IPv6 /32) are refused, matching users are disconnected and
  checked again at every registration; kept in `gline-file` across
  restarts
- `REHASH` and `SIGHUP` reload operators, reserved nicks, the MOTD and the
  TLS certificate from the config file; a file with errors changes nothing
- Server linking over P10, as ircu/snircd: GhostIRCd servers link with
  each other and with services (Atheme, newserv, srvx). Password, address
  and TLS with a pinned certificate per link; automatic reconnects; burst
  of servers, users, channels (with ircu's timestamp rules), topics, away
  messages and G-lines; nick collisions by the TS rules; netsplits with
  the usual "server1 server2" quit message; `LINKS`, `CONNECT`, `SQUIT`
- Services: trusted "uworld" servers; service bots (`+k`) cannot be
  kicked, deopped or killed; accounts set by services show in `WHOIS`
  ("is authed as") and WHOX, and give `+x` users `account.users.…`
  hosts; `/msg Q@CServe.example.net` reaches only the bot on that server;
  `$*.example.net` global notices
- QuakeNet limits in the `005` lines: 20 channels, 45 bans, 6 modes per
  command, topics and kicks up to 250 characters, channel names up to 200
- ircu rules: rfc1459 case mapping, nick rules, long nicks cut to `NICKLEN`
  (15), `~` before user names (no ident lookup yet)
- OpenBSD: `pledge` and `unveil` after startup, so the server can never
  run programs and sees only its own files (`sandbox no` to turn it off;
  see [docs/security.md](docs/security.md))
- Ident (RFC 1413): a user name confirmed by the client's ident server is
  shown without the `~` (`ident no` to turn it off)
- Reverse DNS for client hosts, accepted only if it resolves back
- QuakeNet-style protection: at most 5 connections per host (an IPv4
  address or an IPv6 /64), reconnect throttling ("throttled", as ircu),
  target change limits (numeric 439: 10 new nicks or channels to start
  with, one more every 2 minutes, up to 20; kept across reconnects), with
  `CPRIVMSG`/`CNOTICE` for ops and voices to reach their channel's users
  without using targets; ircu flood control (2 seconds of lag per command after a 10-second burst,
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

Run it as its own unprivileged user. Signals: `SIGHUP` reloads operators,
reserved nicks, the MOTD and the TLS certificate; `SIGTERM` or `SIGINT` disconnects everyone and
stops.

**IPv4 and IPv6** are listed separately in the config (`0.0.0.0:6667` and
`[::]:6667`). IPv6 listeners only accept IPv6, which is how OpenBSD always
works and is made the same on Linux and the other BSDs.

## Layout

```
cmd/ghostircd/      the program: flags, signals
internal/config/    the config file
internal/irc/       protocol: message parsing, case mapping, masks, numerics
internal/nickres/   reserved nicks and look-alike detection
internal/crypt/     SHA-512 crypt for operator passwords
internal/p10/       P10 wire format: numerics, encoded IPs, lines
internal/server/    listeners, connections, flood control, commands;
                    link.go, network.go and p10in.go for server links;
                    channel.go and channel_cmds.go for channels,
                    query_cmds.go for WHO/WHOIS/AWAY/ISON/USERHOST
contrib/            service files for systemd, FreeBSD, OpenBSD, NetBSD
```

## Roadmap

1. ~~Channels~~ (done)
2. ~~QuakeNet behaviour~~: target change limits, throttling and hidden
   hosts are done; account hosts come with services
3. ~~Operators~~ (done)
4. ~~Server links (P10) and services support~~ (done; next: testing
   against live Atheme and newserv, and SASL through services)
5. IRCv3: the common capabilities and message tags are done
6. ~~Ident lookups~~ and ~~`pledge`/`unveil` on OpenBSD~~ (done);
   Capsicum on FreeBSD needs privilege separation first (see
   docs/security.md)

### Next generation

Additive throughout: every new feature is opt-in for clients that ask
for it, and classic clients, P10 links and services keep working.

1. ~~Message foundation~~ (done): message tags, message IDs, `TAGMSG`,
   batches and labeled responses, which carry replies, reactions and
   typing indicators
2. ~~Accounts built in~~ (done): registration, login and SASL (PLAIN,
   and EXTERNAL with client certificates); next, account management
   (passwords, certificates), nick protection and channel registration
3. History: chat history and read markers, stored by the server
4. A web client: a WebSocket listener and a GhostNet browser client
   served by the server

## Linking a network

Give every server its own `numeric`, a `listen-server` address, and a
`link` line for each server it links with, the same password on both
ends; see the end of [ghostircd.conf.example](ghostircd.conf.example).
A small network is a hub that the other servers connect to with
`autoconnect=yes`, and services that connect to the hub.

For services, see [docs/services.md](docs/services.md): a `link` line
without an address (they connect in), a `uworld` line, and their own
numeric; Atheme uses its `protocol/asuka` module.

## One address for the whole network

To send users to the closest server through one name (`irc.example.net`)
with automatic failover, see [docs/round-robin.md](docs/round-robin.md)
(Cloudflare Load Balancing, DNS only).

## Security

[docs/security.md](docs/security.md) describes what linked servers and
services are trusted with, the limits on connections and input, and how
to report a vulnerability.

## Testing with Ghostkit

[Ghostkit](https://github.com/lindb88/Ghostkit) has the client-side rules
(parsing, case mapping, masks) that `internal/irc` follows, and its
`docs/quakenet.md` is the checklist for QuakeNet-compatible behaviour. The
plan is to let its irclab scenarios run against a GhostIRCd server too.

## License

MIT, see [LICENSE](LICENSE).
