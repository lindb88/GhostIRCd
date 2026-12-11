# Running services with GhostIRCd

GhostIRCd talks to services over P10, the protocol of ircu and QuakeNet's
snircd. Services connect to one of your servers (usually the hub) as if
they were another server.

This guide covers Atheme, whose P10 code GhostIRCd has been checked
against (`modules/protocol/p10-generic.c` and `asuka.c` in Atheme's
source; the test `TestAthemeCompat` replays Atheme's lines). newserv
(QuakeNet's Q) speaks the same protocol but has not been checked against
its source yet.

## 1. GhostIRCd: let services link

In `ghostircd.conf` on the server services will connect to:

```
numeric         1

# Services run on the same machine, so listen on localhost only.
listen-server   127.0.0.1:4400

link    services.example.net password=CHANGE-ME-svc hosts=127.0.0.1
uworld  services.example.net

# Hidden hosts for logged-in users become <account>.<suffix>.
hidden-host-suffix users.example.net
```

- `link` has no `address`: services connect in, GhostIRCd does not
  connect out to them.
- `uworld` trusts the services server: it may set modes in any channel
  and log users in, and its bots (`+k`) cannot be kicked, deopped or
  killed. Put the same `uworld` line on every server of the network.
- Atheme cannot use TLS for its uplink, so keep the link on localhost or
  a private network, and keep `hosts=` to the address it comes from.

Check the file with `ghostircd -t -config ghostircd.conf`, then reload
with `kill -HUP` (or `REHASH` as an operator): link lines need a restart
the first time, since `listen-server` is only opened at start.

## 2. Atheme: connect to GhostIRCd

In `atheme.conf`:

```
loadmodule "protocol/asuka";

serverinfo {
	name = "services.example.net";
	desc = "Atheme IRC Services";

	/* A P10 numeric of 2 characters, used by no server of the network.
	 * GhostIRCd's "numeric 1" is "AB"; "]]" (4095) is a safe choice. */
	numeric = "]]";

	netname = "GhostNet";

	/* The same as GhostIRCd's hidden-host-suffix. */
	hidehostsuffix = "users.example.net";
	...
};

uplink "irc.example.net" {
	host = "127.0.0.1";
	port = 4400;
	password = "CHANGE-ME-svc";
};
```

- `protocol/asuka` is Atheme's module for QuakeNet's ircu fork, the
  closest to GhostIRCd. `protocol/p10-generic` works too.
- The uplink name must be GhostIRCd's `name`, and the password the one
  on GhostIRCd's `link` line (the same both ways).
- `hidehostsuffix` must match GhostIRCd's `hidden-host-suffix`, so that
  both agree on a logged-in user's hidden host.

Start Atheme. On GhostIRCd, operators with `+s` see
`Link with services.example.net established` and
`Completed net.burst from services.example.net`; `LINKS` lists it.

## 3. What users get

- `/msg NickServ REGISTER …`, `/msg ChanServ REGISTER #chan`, and so on.
  Nicks such as NickServ and ChanServ are reserved for ordinary users,
  so nobody can pretend to be them (see "Reserved nicks" in the README).
- Logged-in users show "is authed as" in `WHOIS`, their account in WHOX
  (`WHO #chan %na`), and with `+x` the host `account.users.example.net`.
- ChanServ's notices to a channel's ops (Atheme's `WC`) reach `@#chan`.
- Services' global notices (`$*.example.net`) reach every user.
- G-lines (AKILLs) set by services are applied, listed by `GLINE`, kept
  in `gline-file`, and passed to the other servers. Atheme's realname
  bans (`$R…`) are not supported yet and are ignored.

## Things to know

- Every server and the services need different numerics.
- All servers of a network should share `cloak-key`,
  `hidden-host-suffix` and the `uworld` list.
- `&channels` stay on their own server and are never sent to services
  or other servers, as in ircu.
- SASL through services is not supported yet.

## newserv

newserv connects the same way: a `link` line with its server name and
password, a `uworld` line, and a numeric of its own. Configure it as for
any P10 hub, using GhostIRCd's server name, `listen-server` address and
link password. It has not been tested with GhostIRCd yet, and some of
its modules expect snircd features; report what does not work.
