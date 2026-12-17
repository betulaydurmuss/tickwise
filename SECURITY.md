# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/tickwise/security/advisories/new)
rather than a public issue.

## What tickwise touches

- It is passive. It only reads capture files: the ones named on the command
  line, standard input for `audit -`, and files uploaded through the panel.
  It never opens a raw socket, never queries a time server and never sends
  a packet. It writes nothing except the files `tickwise demo` and
  `tickwise learn -o` are asked to create.
- Capture files are untrusted input, and forged replies, monlist floods and
  junk sent to port 123 are exactly what they record. Every length is
  checked before it is used: a record larger than 256 KiB, an IP header
  that claims more than the frame holds, a UDP length past the datagram,
  an NTP extension field that runs past the message or a control message
  whose data overruns it stops that packet or becomes a `malformed`
  finding, never a large allocation or a panic. The decoders are covered
  by tests with cut and malformed packets.
- Fragments are counted and skipped, not reassembled.
- Memory is bounded per capture: at most 1 024 servers, 8 192 clients,
  2 048 findings and 8 192 requests waiting for their reply, with 256
  offset samples per client and server pair. Beyond that, what arrives is
  counted, not stored, so a scan or a flood cannot exhaust memory.
- Policy files are parsed strictly; a bad line is reported with its file
  and line number and nothing is loaded. A line is at most 64 KiB.

## The panel

- A capture shows every host that keeps time, the servers it trusts and
  how wrong its clock is. The panel listens on `127.0.0.1:8764`. An address
  outside loopback needs `-listen-any`, and then also a token (`-token` or
  `$TICKWISE_TOKEN`).
- With a token set, every API request must carry it as a bearer header or a
  `token` query parameter, compared in constant time. `/healthz` and the
  static page are the only open routes; the page asks for the token.
- Uploads are limited by `-max-upload` (256 MiB by default) and can be
  turned off with `-max-upload 0`. An upload that is not a capture is
  refused before anything is kept. Uploaded names are reduced to letters,
  digits, dot, dash and underscore. The policy check takes at most 64 KiB.
- Reference IDs, kiss codes and control data come from the network and may
  hold anything. They are shown as text, never as HTML, and the pages are
  served under a strict content security policy: scripts and styles come
  from the binary itself, nothing inline, no third-party hosts.
