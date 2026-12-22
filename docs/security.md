# Security model

This describes who GhostIRCd trusts with what, and the limits it puts on
connections. Report vulnerabilities privately to the repository owner
rather than in a public issue.

## Server links

A server may link only if a `link` block names it, and only when:

- the password matches (compared in constant time);
- it connects from an address in `hosts=`, if the block has one;
- with `tls=yes` or `certfp=`, the connection is TLS: a server that must
  use TLS is refused over plaintext, before GhostIRCd sends its own
  password;
- with `certfp=`, its certificate's SHA-256 fingerprint matches (when it
  connects here, and when GhostIRCd connects to it). `certfp=` turns TLS
  on (`tls=no` with it is a configuration error), and GhostIRCd sends its
  `PASS` on an outgoing link only after the TLS handshake and the
  fingerprint check have succeeded;
- when GhostIRCd connects out with TLS and no `certfp`, the certificate
  is verified against the system's certificate authorities;
- its numeric and name are not already in use.

Before a server has given a valid `SERVER` line it is "pending". At most
16 server connections may be pending at once, and 4 from one host (an
IPv4 address, or an IPv6 /64). A connection from an address that no
`link` block allows (when every block has `hosts=`) is closed at once.
Pending connections are closed after 30 seconds (15 for the TLS
handshake). Use a firewall or a private address for `listen-server` as
well: the link password is sent in clear text unless the link uses TLS.

## What linked servers may do

Linked servers trust each other, as in ircu: a line from a server (or
relayed by it) is taken as true, and every line is checked to come from
the direction of its source ("fake direction" lines are dropped).

Some commands are kept for operators and services. They are accepted
from:

| P10 | What | Accepted from |
|---|---|---|
| `GL` | add or remove a G-line | a server; a user on a uworld server; an operator |
| `D` | kill a user | the same |
| `SQ` | remove a server | the same |
| `OM`, `CM` | operator mode, clear modes | the same |
| `WA` | wallops | the same |
| `P`/`O` to `$mask` | message to every user of the servers | the same |
| `AC` | set or clear a user's account | a uworld server, or a user on one; or a server, for its own users |

Anything else is dropped, not passed on, logged and shown to operators
with `+s` (at most one notice per 10 seconds). ircu itself accepts `AC`
from any server; GhostIRCd only from services, and from a server about
its own users (which it could already claim in `N … +r account`; this is
how the built-in accounts reach the network, see
[accounts.md](accounts.md)). Since accounts decide who someone is, no
server can set the account of another server's user. List the services servers under `uworld`, the same on
every server.

A server that is linked can still lie about its own users: it can
introduce them as operators, or as logged in to an account (`N … +r
account`), which P10 needs so that logins survive a netsplit and cannot
be checked. The rules above stop ordinary users of a linked server, and
mistakes by its software, not a linked server that is hostile: links are
trust, so link only servers you run, and protect them with `tls=yes`,
`certfp=` and `hosts=`.

## Limits on input

- Client lines: 512 bytes plus 8191 for IRCv3 tags; longer lines get
  417 and are discarded, and a client that sends more than 64 KiB
  without a line end is disconnected.
- A CR or NUL inside a line, from a client or a server, is removed: IRC
  allows neither, and other software may take a lone CR as a line end.
- SASL data is base64 and can hold any bytes, so the account name must be a
  valid nick and the password a possible one before anything is passed on.
  As a last guard, a line with a line end in it is never sent to a server.
- Server lines: at most 512 bytes with CR LF, as P10 says; a server that
  sends a longer line, or data without a line end, is disconnected. So a
  line relayed from one server to another is always passed on unchanged.
- Lines GhostIRCd builds always fit too: only free text (messages,
  reasons, topics, descriptions) is ever shortened, at a UTF-8 boundary;
  channel mode changes are split over several complete `M` lines; burst
  lines are measured; ban masks (250), G-line masks (200) and account
  names (64) are capped. A line that would still be too long is not sent
  at all (and logged as a bug), never cut, since a cut could change a
  mask, a target or a timestamp.
- Ident replies come from the client's own machine, so they are
  untrusted: the reply must name the exact ports of the connection, is
  read up to 1000 bytes within 5 seconds, and its user name is used only
  if it is a valid IRC user name of at most 10 characters as it stands,
  with no `~`; anything else is ignored (never cleaned up or cut to fit,
  which could make it match another user's name) and the client gets the
  `~` name instead. A missing or slow ident server only delays
  registration by those 5 seconds, at the same time as DNS.
- Flood control, receive and send queues, connection limits per host,
  reconnect throttling and target limits are described in the README.

## Built-in accounts

See [accounts.md](accounts.md). In short: passwords are stored as
SHA-512 crypt hashes in a file readable by its owner only; requests that
carry passwords go only over TLS links and only between GhostIRCd
servers; only the account server's answers (`XS`) are accepted; the
account server hashes at most two passwords at a time; wrong passwords
are limited per host (10 in 10 minutes), per account (100 in 10 minutes), per
connection (5) and registrations per host (5 an hour); logins to unknown accounts take as
long as wrong passwords.

## Sandboxing

On OpenBSD the server restricts itself once it has started (its
listeners open, its configuration, MOTD, certificate and G-lines
loaded), unless the config says `sandbox no`:

- `pledge("stdio rpath inet dns", "")`, plus `wpath cpath` when there is
  a `gline-file`. No exec promises, so it can never run another program.
- `unveil`: the directories of the config file, MOTD and TLS certificate
  and key, read only (with the targets of symbolic links, for certbot's
  `live/` links), the directory of the G-line file, read and write, and
  the system's resolver, CA certificate and time zone files. Nothing
  else on the system is visible to it.
- If either call fails the server stops rather than run unrestricted.
- REHASH still works, as long as the files stay in those directories. A
  REHASH that names a file elsewhere fails and keeps the old settings,
  and says a restart is needed.

The end-to-end test `TestSandboxedServer` runs the real server with the
sandbox on, on every CI system, and on OpenBSD checks that a file outside
the allowed directories is refused.

FreeBSD's Capsicum is not used yet, deliberately. Its capability mode
takes away opening files by path and making new connections, and this
server needs both after startup: DNS and ident lookups, outgoing server
links, and rereading files on REHASH. Restricting only the rights of
already open sockets would add little. Doing it properly needs privilege
separation: a small helper process that keeps those powers and hands
the sandboxed server what it asks for. That is a larger design change,
left for later. (Linux has seccomp and Landlock, likewise not used yet.)

The `golang.org/x/sys` module (v0.30.0, the last release that supports Go
1.22) provides the system calls; `go.sum` pins its checksum, which
matches the Go checksum database.

## Secrets

- Operator passwords are stored as SHA-512 crypt hashes. Link passwords
  are stored as given, since they must be sent; keep the config file
  readable only by the server's user (`chmod 600`).
- Passwords are never written to the log.
- `gline-file` is written with mode 600.
