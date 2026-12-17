<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="tickwise" src="docs/assets/wordmark-light.svg" width="470">
</picture>

NTP audit from packet captures: finds the time servers on a network, works out how far every clock is from the others, draws who takes time from whom, and catches falsetickers, forged replies, monlist amplification and the other ways time goes wrong.

[![ci](https://github.com/betulaydurmuss/tickwise/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/tickwise/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/tickwise/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/tickwise/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-16a34a)
[![MIT](https://img.shields.io/badge/license-MIT-5d636b)](LICENSE)

## What it does

Certificates, Kerberos tickets, two-factor codes, log correlation and
database replication all assume that clocks agree. Plain NTP carries no
proof of who sent a reply, a misconfigured server answers with confidence
while being wrong, and an old daemon will happily send a stranger fifty
times more traffic than it asked for. The evidence of all of it travels on
UDP port 123.

tickwise reads a pcap or pcapng capture, decodes Ethernet, Linux cooked,
loopback and raw IP frames down to UDP, and parses every NTP message:
client and server exchanges, symmetric peers, broadcasts, mode 6 control
and mode 7 private messages, extension fields, MACs and NTS. It matches
each reply to the request it answers and, from the four timestamps of the
exchange and the moment the capture saw the reply, works out:

- **servers**: each host that answered with time, its stratum, reference
  and upstream server, root delay and dispersion, its offset from the
  **consensus** (the median of all servers), jitter, the clients it served,
  the kiss codes it sent and the authentication it used;
- **clients**: each host that asked, the servers it asks, its own clock's
  offset from the consensus over time, jitter, delay, poll interval and
  authentication;
- **the stratum tree**: each clock under the one it takes time from, read
  from the reference IDs, with loops in red.

It checks them against a **policy** that names your time servers, who may
query their state, how far clocks may drift and the authentication
exchanges must carry, and raises **findings**: 25 checks, from a laptop
seconds off to a reply forged with a guessed origin timestamp.

tickwise only reads files. It never queries a server and never sends a
packet. It has no dependencies beyond the Go standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>file, upload, growing file] --> R[pcap reader]
    D[demo office] --> C
    R --> C[capture]
    C --> K[packet<br/>Ethernet, SLL, IPv4, IPv6, UDP]
    K --> N[ntp<br/>header, extensions, MAC, NTS,<br/>control, private]
    N --> A[clock<br/>exchanges, offsets, consensus, tree]
    P[policy] --> A
    A --> O[report<br/>table, json, markdown]
    A --> S[panel<br/>API + SSE]
```

How offsets are worked out, how each check decides, the limits and the
policy format are described in [docs/architecture.md](docs/architecture.md).

## Screenshots

Every clock at once. Servers above the axis, clients below, each placed by
its offset from the consensus on a scale that is linear inside 100µs and
logarithmic beyond, so a desktop a millisecond off and a laptop seconds off
both find a place. The green band is the tolerance of the policy. Below,
the serious findings.

![Overview](docs/screenshots/overview.png)

The stratum tree, one row per stratum: reference clocks on top, then the
upstream servers, the office servers and their clients. Solid lines are
where a clock takes its time, dashed lines the other servers it asks. The
two lab servers take time from each other; the NAS answers while
unsynchronised and its cameras follow it.

![Stratum tree](docs/screenshots/tree.png)

One server: ntp3 follows an upstream clock 851ms ahead of the rest, so
everything that trusts it is wrong by as much. Its offset over the capture
against the tolerance band, its clock and service, and the clients it
served.

![A server](docs/screenshots/server.png)

<details>
<summary>A client, servers, clients, findings and policy</summary>

![A client](docs/screenshots/client.png)
![Servers](docs/screenshots/servers.png)
![Clients](docs/screenshots/clients.png)
![Findings](docs/screenshots/findings.png)
![Policy](docs/screenshots/policy.png)

</details>

## Install

```sh
go install github.com/betulaydurmuss/tickwise/cmd/tickwise@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/tickwise/releases).

## Capturing

Any capture that holds the NTP traffic will do; a filter keeps it small.
On a time server, a router or a mirror port:

```sh
tcpdump -i eth0 -w time.pcap udp port 123
```

Offsets are measured at the point of capture: a client's offset is only
as good as the servers it asked, and the consensus needs at least three
servers to name a falseticker. A capture taken on a time server itself
sees its own replies leave at once, which is fine. A few poll intervals
(ten minutes or so) give every client time to ask more than once.

## Usage

```sh
# Audit a capture against your time servers
tickwise audit -policy site.policy time.pcap

# Only the serious findings, as Markdown for a ticket
tickwise audit -policy site.policy -level bad -format markdown time.pcap > audit.md

# Fail a CI step or a cron job when anything serious turns up
tickwise audit -policy site.policy -fail-on bad time.pcap

# Without a policy, servers are compared with each other only
tickwise audit time.pcap

# The servers, one in full, the clients, one in full, and the tree
tickwise servers time.pcap
tickwise server -addr 192.0.2.3 time.pcap
tickwise clients -format json time.pcap
tickwise client -addr 192.0.2.18 time.pcap
tickwise tree time.pcap

# Draft a policy from a capture of a healthy network, check it
tickwise learn -o site.policy time.pcap
tickwise policy -check site.policy

# Every finding tickwise can raise
tickwise checks

# The panel, on files, on a file tcpdump is still writing, or on the demo
tickwise serve -policy site.policy time.pcap other.pcapng
tickwise serve -follow -policy site.policy /tmp/time.pcap   # with: tcpdump -i eth0 -w /tmp/time.pcap udp port 123
tickwise serve -demo                                        # http://127.0.0.1:8764/

# Write the demo capture and its policy to look at in other tools
tickwise demo -o demo.pcap -policy-out demo.policy
```

Flags come before file names.

```
$ tickwise audit -policy demo.policy -limit 5 demo.pcap
demo.pcap  ethernet  1407 frames over 9m57s, policy demo.policy: time is wrong or under attack
14 servers, 28 clients; 1347 NTP messages, 581 exchanges matched, 9 replies answering nothing
the servers agree on a time +257µs from the capture's clock
findings: 11 bad, 20 warn, 3 info

LEVEL  FINDING       SUBJECT                  SEEN  LAST      DETAIL
bad    falseticker   gps-south 198.51.100.12  10    09:09:39  is +850ms from the consensus of 12 servers
bad    falseticker   ntp3 192.0.2.3           116   09:09:59  is +851ms from the consensus of 12 servers
bad    clock-error   192.0.2.18               30    09:09:59  is +2.70s from the consensus
bad    stratum-loop  lab-b 192.0.2.41         9     09:09:02  lab-a → lab-b → lab-a
bad    stratum-loop  lab-a 192.0.2.40         17    09:09:06  lab-a → lab-b → lab-a
```

```
$ tickwise servers -policy demo.policy demo.pcap
SERVER          NAME       STRATUM        REFID                  UPSTREAM        OFFSET   JITTER  DELAY  ROOT DIST  CLIENTS  REPLIES  AUTH       POLICY    WORST
198.51.100.10   gps-east   1              GPS                    -               −322µs   611µs   22ms   198µs      1        10       nts        listed    -
198.51.100.11   pps-west   1              PPS                    -               −316µs   563µs   22ms   289µs      2        20       nts        listed    -
198.51.100.12   gps-south  1              GPS                    -               +850ms   685µs   22ms   244µs      1        10       nts        listed    bad
2001:db8:1::10  gps-six    1              GPS                    -               −273µs   78µs    22ms   198µs      1        10       nts        listed    -
192.0.2.1       ntp1       2              198.51.100.10          198.51.100.10   +28µs    88µs    300µs  13ms       14       214      none       listed    -
192.0.2.2       ntp2       2              198.51.100.11          198.51.100.11   −658µs   77µs    300µs  15ms       13       119      none       listed    info
192.0.2.3       ntp3       2              198.51.100.12          198.51.100.12   +851ms   83µs    300µs  14ms       12       116      none       listed    bad
198.51.100.50   -          2              198.51.100.77          -               −843µs   69µs    22ms   20ms       1        9        none       unlisted  warn
2001:db8::123   ntp6       2              2001:db8:1::10 (hash)  2001:db8:1::10  −28µs    63µs    300µs  11ms       2        20       nts        listed    -
192.0.2.5       legacy     3              192.0.2.1              192.0.2.1       +2.73ms  62µs    300µs  1.81s      1        9        none       listed    bad
192.0.2.254     -          3              192.0.2.2              192.0.2.2       -        -       -      -          0        0        none       -         info
192.0.2.40      lab-a      4              192.0.2.41             192.0.2.41      +45ms    44µs    300µs  41ms       1        17       none       listed    bad
192.0.2.41      lab-b      5              192.0.2.40             192.0.2.40      +44ms    -       350µs  41ms       0        9        symmetric  listed    bad
192.0.2.61      -          16 (unsynced)  INIT                   -               -        -       -      -          2        18       none       unlisted  bad
```

```
$ tickwise tree demo.pcap
GPS (reference clock)
└─ 198.51.100.10  stratum 1  −322µs
   └─ 192.0.2.1  stratum 2  +28µs  [warn]  also asks 198.51.100.11
      ├─ 192.0.2.10  stratum 3  +768µs  also asks 192.0.2.2, 192.0.2.3
      ├─ 192.0.2.18  stratum 3  +2.70s  [bad]  also asks 192.0.2.2, 192.0.2.3
      ...
      └─ 192.0.2.5  stratum 3  +2.73ms  [bad]
         └─ 192.0.2.80  stratum 4  +3.72ms
...
```

### Policy

```
# The office's time servers, and the upstream servers they use.
server 192.0.2.1 name ntp1 stratum 2
server 192.0.2.2 name ntp2 stratum 2
server 2001:db8::123 name ntp6 stratum 2
server 198.51.100.10 name gps-east stratum 1

# Only the monitoring host may ask servers for their state.
control 192.0.2.250

max-offset 100ms
max-jitter 10ms
max-delay 150ms
auth symmetric
```

| Statement | Meaning |
|---|---|
| `server ADDRESS [name LABEL] [stratum N]` | one of our time servers; with `stratum`, announcing a higher stratum is drift; a server that answers clients and is not listed is `unknown-server` |
| `control ADDRESS\|PREFIX...` | hosts allowed to send control (mode 6) and private (mode 7) queries; an answer to anyone else is `control-query` |
| `max-offset DURATION` | the largest offset of a client from the consensus before `offset` (128ms by default) |
| `max-jitter DURATION`, `max-delay DURATION`, `max-distance DURATION` | limits for `jitter` (20ms), `delay` (250ms) and `root-distance` (1.5s) |
| `auth none\|symmetric\|nts` | the least authentication an exchange with a listed server must carry; weaker is `no-auth` |

Durations take `ns`, `us`, `µs`, `ms`, `s`, `m` and `h`. `tickwise learn`
writes a draft from a capture: every server that answered and raised no
serious finding, with the stratum it announced. Check each one before
trusting it.

### Findings

| Level | Code | Raised when |
|---|---|---|
| bad | `clock-error` | a client's clock is more than a second from the consensus |
| bad | `falseticker` | a server is more than 100ms from the consensus of at least three servers |
| bad | `unsynced-server` | a server answers with leap indicator 3 or stratum 16 |
| bad | `spoofed-reply` | replies reach a client that match no request it sent, or come from a server it never asked |
| bad | `monlist` | a server answers the mode 7 monlist request |
| bad | `amplification` | a server sends at least 20 000 bytes of control or private answers, ten times what it was sent |
| bad | `kiss-deny` | a server refuses a client with DENY or RSTR |
| bad | `stratum-loop` | servers take time from each other in a circle |
| warn | `offset`, `jitter`, `delay` | a client is past the policy's offset, its offset wanders, or its round trip is long |
| warn | `root-distance`, `stale-reference` | a server is far from its reference clock, or has not heard from it in over an hour |
| warn | `unknown-server`, `policy-drift` | a server the policy does not list answers clients, or announces a higher stratum than it allows |
| warn | `no-auth` | exchanges with a listed server carry less authentication than the policy asks |
| warn | `control-query` | a server answers mode 6 or mode 7 queries from a host the policy does not allow |
| warn | `kiss-rate`, `fast-poll` | a server tells a client to slow down, or a client polls more often than every 8 seconds |
| warn | `old-version`, `malformed` | NTP version 1 or 2, or a message that cannot be read |
| info | `leap-pending`, `broadcast`, `symmetric`, `kiss` | a leap second is announced, a server broadcasts, two servers peer, or another kiss code is sent |

`tickwise checks` lists them with what each means and what to do.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng with
several interfaces and timestamp resolutions. Ethernet with VLAN tags,
Linux cooked (v1 and v2), BSD loopback and raw IPv4 and IPv6. IPv6
extension headers are walked; fragments are counted and skipped. Packets
cut by a snap length are read as far as the 48-byte NTP header goes.

### Container

```sh
docker build -t tickwise .
docker run --rm -p 127.0.0.1:8764:8764 -e TICKWISE_TOKEN=change-me tickwise
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, against the policy
beside them, with uploads off.

## Limits

tickwise sees what the capture saw, from where it was taken. Offsets are
measured against the consensus of the servers in the capture, not against
true time: if every server is wrong by the same amount, so is the
consensus, and nothing stands out. A client's offset comes through the
servers it asked and the path to them, so an asymmetric route shows up as
offset. With fewer than three servers there is no majority, and no server
is called a falseticker. A forged reply that copies the origin timestamp
of a real request, which only an attacker on the path can see, matches and
counts as genuine; authentication is what stops it, which is why the
policy can require it. NTS and symmetric keys are recognised, not
verified.

## Security note

tickwise reads untrusted files: every length is checked before use, and
servers, clients, pending requests and findings are all bounded, so a scan
or a flood cannot exhaust memory. Reference IDs and control data come from
the network and are always shown as text. The panel listens on loopback by
default; any other address needs `-listen-any` and a token. Uploads are
size-limited and can be turned off with `-max-upload 0`. The demo uses
only documentation addresses (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 2001:db8::/32). See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
