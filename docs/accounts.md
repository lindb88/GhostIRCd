# Built-in accounts

GhostIRCd keeps user accounts itself, so a network needs no separate
services package to let users register and log in. (External services
such as Atheme can still be linked as before; see
[services.md](services.md).)

## Setting it up

One server on the network keeps every account: the **account server**.
Name it in the config of every server, and give it, and only it, a file
for the accounts:

```
# on every server
account-server  irc.example.net

# on irc.example.net only
account-file    /var/db/ghostircd/accounts.json
```

The file is JSON, holds one SHA-512 crypt hash per account (never the
password), is replaced atomically on every change, and is readable by
its owner only. Back it up like any database.

The other servers pass registrations and logins to the account server
over the network. That needs:

- **TLS links** all the way: requests carry passwords, so a server sends
  them only over a link that completed a TLS handshake (`tls=yes`,
  ideally with `certfp=`). Over a plaintext link the user is told that
  accounts are unavailable.
- **GhostIRCd servers** on the path. GhostIRCd servers mark themselves
  with the flag `G` in the P10 SERVER line, and the account messages
  (`XR`, `XS`) only ever go to servers with that flag. A classic ircu or
  snircd server in between cannot pass them on.

If the account server is unreachable, users already logged in stay
logged in; new registrations and logins fail with
`TEMPORARILY_UNAVAILABLE` until it is back.

## For users

**Registering** (IRCv3
[account-registration](https://ircv3.net/specs/extensions/account-registration)):

```
REGISTER <account> <email> <password>
REGISTER * * correct-horse-battery     (* = my nick; no email)
```

It works before or after connecting. Account names follow the rules for
nicks, reserved nicks (the services and look-alike names) cannot be
registered, and passwords need at least 8 characters. Connecting with a
TLS client certificate when registering adds the certificate to the
account, for SASL EXTERNAL. The answer is `REGISTER SUCCESS`, and the
user is logged in at once, or a `FAIL REGISTER <code>`.

**Logging in** with SASL, which every current client supports:

- `PLAIN`: account name and password.
- `EXTERNAL`: the client certificate added when registering.

The `sasl` and `draft/account-registration` capabilities are offered only
on networks with an `account-server`.

Logged-in users show their account in WHOIS (330), in `account-tag` and
`extended-join`, and get the account-based hidden host with `+x`.

## Limits that protect the account server

- Hashing is slow on purpose, so the account server hashes at most two
  passwords at a time and turns requests away (`TEMPORARILY_UNAVAILABLE`)
  when more than 32 are waiting.
- Each host (counted as for connection limits) may fail 10 logins within
  10 minutes; after that its SASL logins are refused without asking the
  account server.
- After 100 wrong passwords within 10 minutes, from any hosts, an account
  refuses passwords until the 10 minutes have passed. One host cannot reach
  this, so it cannot keep the owner out; someone with ten or more hosts
  still can, for that long. `EXTERNAL` (a certificate) keeps working.
- A password over 300 characters is refused without hashing it.
- A connection is closed after 5 failed SASL attempts.
- Each host (counted as for connection limits) may try 5 registrations an
  hour.
- A login to an unknown account takes as long as a wrong password, so
  timing does not tell which accounts exist (REGISTER does, by design).

## On the wire

Between GhostIRCd servers, routed hop by hop to the server named by its
numeric:

```
<origin> XR <account server> <reqid> REGISTER|LOGIN|CERT <account> <email|*> <certfp|*> :<password>
<account server> XS <origin> <reqid> OK|FAIL <account|*> <code|*> :<text>
```

`XS` is accepted only from the account server. On success the user's
own server logs the user in and tells the network: in the N line (`+r
account`) for a user not yet connected, or with `AC` for one who is. A
server may send `AC` for its own users, and services (uworld) for anyone;
other `AC` lines are refused.

## Not yet

Password changes, dropping an account, email verification, adding more
certificates, nick protection and channel registration come next.
