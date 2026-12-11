# One address for the network, the closest server for each user

Users connect to `irc.example.net` and land on the server nearest to
them; a server that is down drops out by itself. This is done in DNS, so
GhostIRCd needs no special support: the client simply connects to the
address DNS gave it.

This guide uses Cloudflare Load Balancing. Other GeoDNS services (AWS
Route 53, NS1, or PowerDNS with Lua records) work the same way.

## Before you start

- Your domain's DNS is on Cloudflare.
- Load Balancing is a paid add-on (from about $5 a month on the Free
  plan; check the dashboard for current pricing and how many endpoints
  your plan allows).
- Each server has its own name too: `eu.irc.example.net`,
  `us.irc.example.net`, and so on, as plain DNS records. Users who want a
  particular server, bouncers and staff use these.

## Keep it DNS-only (grey cloud)

The IRC records must be **DNS only** (grey cloud), never proxied (orange):

- Cloudflare's proxy only carries HTTP(S); IRC on 6667/6697 does not go
  through it.
- Cloudflare Spectrum can proxy TCP, but every user would then appear to
  come from a Cloudflare address. GhostIRCd's connection limits per host,
  reconnect throttling, G-lines, bans and cloaks all depend on the real
  address, so they would stop working.

A grey-cloud load balancer answers DNS queries with the IP address of
the chosen server, and the client connects to it directly.

## 1. A monitor: is the server up?

Load Balancing → **Monitors** → **Create monitor**:

| Field | Value |
|---|---|
| Type | TCP |
| Port | 6697 (the TLS port; it is the one users should use) |
| Interval | 60 seconds |
| Timeout | 5 seconds |
| Retries | 2 |

A TCP monitor only checks that the port accepts a connection. Cloudflare
probes from its own addresses, so the probes count as connections from
those hosts: they connect and close at once, which stays well within
`max-per-ip` and `throttle-count`, but do not G-line Cloudflare's ranges.

## 2. One pool per server

Load Balancing → **Pools** → **Create pool**, once per server (or once
per region, with every server of that region in it):

- **Name**: `eu`, `us`, …
- **Endpoints**: the server's IPv4 address, and its IPv6 address as a
  second endpoint.
- **Monitor**: the TCP monitor from step 1.
- **Latitude and longitude**: where the server is. Proximity steering
  needs these.
- **Health check regions**: the ones nearest the server, or all.

## 3. The load balancer

Load Balancing → **Create load balancer**:

1. **Hostname**: `irc.example.net`.
2. **Proxy**: off (grey cloud, DNS only).
3. **Pools**: add every pool. The order is the fallback order when no
   steering applies; put your best-connected server first. Set a
   **fallback pool** too.
4. **Traffic steering**: **Proximity**. Each user gets the nearest
   healthy pool by the coordinates you entered. Proximity uses the
   user's network (EDNS Client Subnet) when their resolver sends it, and
   otherwise the resolver's location, so users of distant public
   resolvers may now and then get a farther server.
   - **Geo** steering is the alternative: you map countries or regions
     to pools yourself (for example Europe → `eu`, North America →
     `us`). Without client-subnet information it goes by the Cloudflare
     data centre that answered the query.
5. **TTL**: short, 30–60 seconds, so a failed server leaves clients'
   caches quickly.

Check it from a few places:

```
dig +short irc.example.net A
dig +short irc.example.net AAAA
```

Each should return the address of the nearest healthy server. Stop
GhostIRCd on one server and, within a couple of monitor intervals, its
address should no longer be given out.

## 4. TLS certificates for the shared name

Users connect to `irc.example.net` but reach different servers, so every
server's certificate must include `irc.example.net` as well as its own
name, or TLS clients refuse it.

With Let's Encrypt, the HTTP challenge cannot work for a name that
points at several machines; use the DNS challenge with a Cloudflare API
token (permission: Zone → DNS → Edit, for this zone only). With certbot
and its `certbot-dns-cloudflare` plugin, on each server:

```
# /etc/letsencrypt/cloudflare.ini (chmod 600)
dns_cloudflare_api_token = <token>
```

```
certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini \
  -d irc.example.net -d eu.irc.example.net
```

Point `tls-cert` and `tls-key` at the files certbot writes
(`fullchain.pem` and `privkey.pem`), and reload GhostIRCd after each
renewal, for example with a certbot deploy hook:

```
certbot renew --deploy-hook "kill -HUP $(pidof ghostircd)"
```

(or `systemctl reload ghostircd`, `service ghostircd reload`, `rcctl
reload ghostircd`). SIGHUP reloads the certificate without dropping
anyone.

## 5. GhostIRCd settings that must match

So that users look the same whichever server they land on, every server
of the network needs the same:

- `cloak-key`
- `hidden-host-suffix`
- `uworld` list
- `network` name

and each its own `name` and `numeric`. Server links themselves should
use the servers' own names and addresses (`eu.irc.example.net`), never
the load-balanced name.

## What this does not do

- It does not move users who are already connected: they stay on their
  server until they reconnect.
- It does not balance by load: with Proximity steering everyone near one
  server goes to it. If one server fills up, add servers to that region's
  pool (users are spread over the healthy endpoints of a pool) or use
  Geo steering to send some regions elsewhere.
