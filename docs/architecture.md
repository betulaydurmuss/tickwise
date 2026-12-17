# Architecture

tickwise is one binary in plain Go with no dependencies. A packet goes
through the same steps whether it comes from a file, a file that is still
growing, an upload or the built-in demo.

```mermaid
flowchart TB
    subgraph input
        F[file or stdin] --> PR[pcap.Reader<br/>pcap, pcapng]
        G[growing file] --> FO[pcap.Follow] --> PR
        U[upload] --> PR
        DM[demo.Frames]
    end
    PR --> CA[capture.Capture]
    DM --> CA
    CA --> DE[packet.Decode<br/>link, IP, UDP]
    DE -->|port 123| AU[clock.Auditor]
    AU --> NT[ntp.Parse<br/>header, extensions, MAC<br/>ParseControl, ParsePrivate]
    PO[policy.Policy] --> AU
    AU --> V[views<br/>servers, clients, pairs, tree, findings]
    V --> RP[report<br/>table, json, markdown]
    V --> SV[server<br/>JSON API, SSE, panel]
```

| Package | Role |
|---|---|
| `internal/pcap` | Reads classic pcap and pcapng, both byte orders and every timestamp resolution; `Follow` turns a file being written into a stream; writes pcap for the demo. |
| `internal/packet` | Decodes Ethernet (with VLAN tags), Linux cooked v1 and v2, BSD loopback and raw IP down to UDP: IPv4 options, IPv6 extension headers, fragments refused; builds frames with correct checksums for tests and the demo. |
| `internal/ntp` | Reads and writes NTP messages: the 48-byte header, 64-bit timestamps across the era boundary, RFC 7822 extension fields, the MAC of symmetric keys and crypto-NAK, NTS fields; mode 6 control and mode 7 private messages. |
| `internal/policy` | Reads, checks and writes policy files. |
| `internal/clock` | The engine: matches exchanges, works out offsets and the consensus, keeps servers, clients and pairs, builds the stratum tree and raises findings. |
| `internal/capture` | Ties a source of frames to an auditor; safe for the server to read while frames arrive. |
| `internal/report` | Writes the views as a table, JSON or Markdown, and the tree as a drawing. |
| `internal/server` | The JSON API, the change stream and the embedded panel. |
| `internal/demo` | Ten minutes of an office's time service with every problem tickwise knows. |

## From bytes to message

A frame is decoded down to UDP. Anything that is not UDP, not to or from
port 123, a fragment, cut short or of an unknown link type is counted by
reason and skipped. An NTP message shorter than 48 bytes, of mode 0 or of
a version other than 1 to 4 is `malformed`. A message cut by the snap
length is read as far as its header. Extension fields are walked by their
own lengths; what is left after them is a MAC of 4 (crypto-NAK), 20 or 24
bytes, or the message is malformed.

The authentication of a message is read from what it carries: an NTS
unique identifier and authenticator field make it `nts`, a MAC with a
digest `symmetric`, a crypto-NAK `crypto-nak`, nothing `none`. A pair of
hosts keeps the weakest authentication it was seen with.

## Exchanges and offsets

A client request (mode 3, or a symmetric message) is remembered by client,
server and transmit timestamp, with the time the capture saw it. A server
reply (mode 4) matches when it comes from that server to that client with
that origin timestamp, within ten seconds; between symmetric peers, within
two of their poll intervals. A matched reply gives four times:

| | |
|---|---|
| T1 | the client's transmit time, from its request |
| T2, T3 | the server's receive and transmit times, from the reply |
| Tq, Tr | when the capture saw the request and the reply |

With T4 = T1 + (Tr − Tq), the client's own measurement is the usual
θ = ((T2 − T1) + (T3 − T4)) / 2, its offset from the server. The server's
clock against the capture's clock is ((T2 − Tq) + (T3 − Tr)) / 2, which
needs no trust in the client at all. The delay is (Tr − Tq) − (T3 − T2).

The **consensus** is the median of every server's offset from the capture
clock, each the median of its own samples. A server's offset in every view
is its offset from the consensus; a client's is its offset from its server
plus that server's offset from the consensus, the median over the servers
it asked. The capture's own clock drops out of both. Jitter is the RMS of
successive differences of the last samples; at most 256 samples are kept
per pair, and traces show at most 240 points.

Replies that match nothing are counted. A reply in the first ten seconds
of a capture may answer a request sent before it began and is ignored.
After that, three replies to a client that match none of its requests, or
come from a server it never asked, are `spoofed-reply`. Only a matched
reply describes its server: a forger cannot change what tickwise believes
about a server by sending as it.

## The stratum tree

Every server that answered becomes a node. A stratum 1 server hangs under
its reference clock (GPS, PPS, ...). A server of a higher stratum hangs
under the host its reference ID names: the IPv4 address itself, or for an
IPv6 upstream the first four bytes of the MD5 of the address, matched
against the servers seen. A reference that names no server in the capture
becomes an external node. A client hangs under the server its own
reference ID names, or under its only server; the others it asks are poll
edges. Following sync edges that come back to where they began is a
`stratum-loop`.

## Findings

Findings are raised as messages arrive (kiss codes, monlist, control
queries, spoofed replies, malformed messages, old versions, broadcasts)
and from the state of the capture when it is asked (offsets, jitter,
delay, falsetickers, loops, policy). Each finding has a code, a subject,
a count and the first and last time it was seen. The catalog in
`internal/clock/catalog.go` holds every code's level, why it matters and
what to do.

| Check | Rule |
|---|---|
| `falseticker` | a server's offset from the consensus is over 100ms, with at least three servers |
| `clock-error`, `offset` | a client's offset is over one second, or over `max-offset` (128ms) |
| `jitter`, `delay` | over `max-jitter` (20ms) with at least four samples, or a median delay over `max-delay` (250ms) |
| `fast-poll` | the median gap between a client's requests to one server is under 8 seconds, over at least 12 requests |
| `root-distance`, `stale-reference` | root delay / 2 + root dispersion over `max-distance` (1.5s), or a reference time more than an hour old |
| `amplification` | control or private answers to one host total at least 20 000 bytes and ten times the requests |
| `monlist` | a mode 7 response to `MON_GETLIST` or `MON_GETLIST_1` |
| `control-query` | a mode 6 or mode 7 response to a host the policy's `control` lines do not allow, or to anyone without a policy |

## Limits

Every map is bounded. Past 1 024 servers, 8 192 clients, 8 192 pending
requests or 2 048 findings, what arrives is counted in the summary and
not stored. A record larger than 256 KiB stops the file. A policy line is
at most 64 KiB.

## Policy

Each line is a statement; `#` starts a comment. A server may be listed
once, a `control` line takes addresses and prefixes, and each limit may be
given once. Errors carry the file name and line. `policy.Format` writes a
policy back in the same form, which is what `learn` and `policy -check`
print.

## The panel

The server serves the embedded page and a JSON API:

| Route | |
|---|---|
| `GET /api/meta` | version, mode, whether uploads are on and a policy is loaded, the captures |
| `GET /api/captures`, `POST /api/captures?name=` | list, or upload a capture |
| `GET /api/captures/{id}` | the view: summary, servers, clients, findings, traces, tree |
| `GET /api/captures/{id}/servers/{addr}`, `.../clients/{addr}` | one host with its exchanges and findings |
| `GET /api/captures/{id}/learn` | a drafted policy |
| `GET /api/captures/{id}/report?format=` | the audit as Markdown, JSON or text |
| `GET /api/policy`, `POST /api/policy/check` | the policy in force; check a policy text |
| `GET /api/checks` | the catalog |
| `GET /api/stream` | server-sent events when a capture changes, at most twice a second |

A view is computed again only when frames arrived since the last one. The
page redraws at most every two seconds while a capture grows, and never
while someone is typing.

## The demo

`internal/demo` builds ten minutes of an office, frame by frame, with
documentation addresses only. Four upstream stratum 1 servers, one of them
850ms ahead; three office servers taking time from them over NTS, so ntp3
inherits the error; an IPv6 server with its own upstream. Desktops ask all
three office servers with symmetric keys; one laptop is 2.7 seconds off
and has no key, one desktop is 180ms off, one has a wobbling clock and one
sits behind a slow VPN. Two lab servers take time from each other. A NAS
answers while unsynchronised and two cameras follow it, one speaking
NTPv2. A printer uses an old server whose reference is five hours stale.
An IoT device polls every two seconds and is told to slow down; another
is refused. A router broadcasts. Someone outside asks the old server for
its state, a spoofed address asks it for monlist and gets 120 answers,
someone forges replies as ntp1 and someone else sends replies nobody asked
for, and a scanner sends junk to port 123. `demo_test.go` checks that every
one of them is found, and nothing else.
