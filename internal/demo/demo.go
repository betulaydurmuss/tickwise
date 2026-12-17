// Package demo writes a made-up capture for trying tickwise without one of
// one's own: ten minutes of an office's NTP traffic seen from the core
// switch. Three stratum 2 servers take time from public stratum 1 servers
// over NTS, desktops ask all three with symmetric keys, an IPv6 server
// serves NTS clients, two lab servers peer with each other, a NAS hands
// out time it does not have, and an old router broadcasts. Along the way:
// a stratum 1 upstream whose GPS lost lock drags one server 850 ms off, a
// laptop is 2.7 seconds wrong, an IoT device polls every two seconds and
// is told to slow down, an off-path host forges replies, an outsider uses
// a legacy ntpd for monlist reflection, and a scanner sends junk to port
// 123. Policy is the policy the office means to follow. Every address is
// from the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
// 203.0.113.0/24 and 2001:db8::/32).
package demo

import (
	"context"
	"io"
	"math/rand/v2"
	"net/netip"
	"sort"
	"time"

	"github.com/betulaydurmuss/tickwise/internal/ntp"
	"github.com/betulaydurmuss/tickwise/internal/packet"
	"github.com/betulaydurmuss/tickwise/internal/pcap"
)

// Start is when the demo capture begins.
var Start = time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)

// Length is how long the demo capture runs.
const Length = 600 * time.Second

// Policy is the time policy of the demo office.
const Policy = `# The office's time servers, and the upstream servers they use.
server 192.0.2.1 name ntp1 stratum 2
server 192.0.2.2 name ntp2 stratum 2
server 192.0.2.3 name ntp3 stratum 2
server 192.0.2.5 name legacy stratum 3
server 192.0.2.40 name lab-a stratum 3
server 192.0.2.41 name lab-b stratum 3
server 2001:db8::123 name ntp6 stratum 2
server 198.51.100.10 name gps-east stratum 1
server 198.51.100.11 name pps-west stratum 1
server 198.51.100.12 name gps-south stratum 1
server 2001:db8:1::10 name gps-six stratum 1

# Only the monitoring host may ask servers for their state.
control 192.0.2.250

max-offset 100ms
max-jitter 10ms
max-delay 150ms
auth symmetric
`

// Frame is one Ethernet frame of the demo capture.
type Frame struct {
	At   time.Duration
	Data []byte
}

func a(s string) netip.Addr { return netip.MustParseAddr(s) }

// host is a machine with a clock error.
type host struct {
	addr netip.Addr
	err  time.Duration
}

// server is how a host answers.
type server struct {
	host
	stratum   uint8
	leap      uint8
	version   uint8
	refid     [4]byte
	rootDelay time.Duration
	rootDisp  time.Duration
	refAge    time.Duration
}

func ref(s string) [4]byte {
	var b [4]byte
	copy(b[:], s)
	return b
}

// Authentication of an exchange.
const (
	authNone = iota
	authKey
	authNTS
)

type gen struct {
	rng    *rand.Rand
	frames []Frame
	port   uint16
}

func (g *gen) send(at time.Duration, src, dst netip.AddrPort, payload []byte) {
	if at < 0 || at >= Length {
		return
	}
	g.frames = append(g.frames, Frame{At: at, Data: packet.Ethernet(packet.Spec{Src: src, Dst: dst, TTL: 64, Payload: payload})})
}

// noise is a small random time, up to d either way.
func (g *gen) noise(d time.Duration) time.Duration {
	return time.Duration(g.rng.Int64N(int64(2*d)+1)) - d
}

func (g *gen) nextPort() uint16 {
	g.port++
	return 32768 + g.port%28000
}

func (g *gen) sign(m *ntp.Message, auth int, request bool) {
	switch auth {
	case authKey:
		m.HasMAC, m.KeyID, m.Digest = true, 7, g.bytes(20)
	case authNTS:
		m.Ext = []ntp.Extension{{Type: ntp.ExtUniqueID, Body: g.bytes(32)}}
		if request {
			m.Ext = append(m.Ext, ntp.Extension{Type: ntp.ExtCookie, Body: g.bytes(100)})
		}
		m.Ext = append(m.Ext, ntp.Extension{Type: ntp.ExtAuthenticator, Body: g.bytes(40)})
	}
}

func (g *gen) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(g.rng.UintN(256))
	}
	return b
}

// exchange is one client request and its reply. up and down are the
// one-way delays; the capture sits beside the client. kiss, when set,
// makes the reply a kiss-o'-death.
type exchange struct {
	at       time.Duration
	client   host
	srv      server
	up, down time.Duration
	auth     int
	version  uint8
	stratum  uint8
	refid    [4]byte
	kiss     string
	lost     bool
}

func (g *gen) exchange(e exchange) {
	now := Start.Add(e.at)
	version := e.version
	if version == 0 {
		version = 4
	}
	req := ntp.Message{Version: version, Mode: ntp.ModeClient, Stratum: e.stratum, Poll: 6, Precision: -20, RefID: e.refid,
		Xmit: ntp.TimeOf(now.Add(e.client.err + g.noise(200*time.Microsecond)))}
	g.sign(&req, e.auth, true)
	port := g.nextPort()
	cl, sv := netip.AddrPortFrom(e.client.addr, port), netip.AddrPortFrom(e.srv.addr, ntp.Port)
	g.send(e.at, cl, sv, req.Marshal())
	if e.lost {
		return
	}
	s := e.srv
	recv := now.Add(e.up + s.err + g.noise(100*time.Microsecond))
	proc := 30*time.Microsecond + time.Duration(g.rng.Int64N(int64(150*time.Microsecond)))
	sv4 := s.version
	if sv4 == 0 {
		sv4 = version
	}
	rep := ntp.Message{
		Leap: s.leap, Version: sv4, Mode: ntp.ModeServer, Stratum: s.stratum, Poll: 6, Precision: -23,
		RootDelay: ntp.ShortOf(s.rootDelay), RootDisp: ntp.ShortOf(s.rootDisp), RefID: s.refid,
		Ref:  ntp.TimeOf(recv.Add(-s.refAge - time.Duration(g.rng.Int64N(int64(30*time.Second))))),
		Orig: req.Xmit, Recv: ntp.TimeOf(recv), Xmit: ntp.TimeOf(recv.Add(proc)),
	}
	if e.kiss != "" {
		rep.Stratum, rep.RefID, rep.Leap = 0, ref(e.kiss), ntp.LeapUnsync
	}
	g.sign(&rep, e.auth, false)
	g.send(e.at+e.up+proc+e.down, sv, cl, rep.Marshal())
}

// Hosts of the demo.
var (
	gpsEast  = server{host: host{a("198.51.100.10"), 0}, stratum: 1, refid: ref("GPS"), rootDisp: 200 * time.Microsecond}
	ppsWest  = server{host: host{a("198.51.100.11"), 50 * time.Microsecond}, stratum: 1, refid: ref("PPS"), rootDisp: 300 * time.Microsecond}
	gpsSouth = server{host: host{a("198.51.100.12"), 850 * time.Millisecond}, stratum: 1, refid: ref("GPS"), rootDisp: 250 * time.Microsecond}
	gpsSix   = server{host: host{a("2001:db8:1::10"), 0}, stratum: 1, refid: ref("GPS"), rootDisp: 200 * time.Microsecond}

	ntp1 = server{host: host{a("192.0.2.1"), 300 * time.Microsecond}, stratum: 2, refid: ntp.RefIDOf(gpsEast.addr), rootDelay: 23 * time.Millisecond, rootDisp: 2 * time.Millisecond}
	ntp2 = server{host: host{a("192.0.2.2"), -400 * time.Microsecond}, stratum: 2, leap: ntp.LeapAdd, refid: ntp.RefIDOf(ppsWest.addr), rootDelay: 25 * time.Millisecond, rootDisp: 3 * time.Millisecond}
	ntp3 = server{host: host{a("192.0.2.3"), 851 * time.Millisecond}, stratum: 2, refid: ntp.RefIDOf(gpsSouth.addr), rootDelay: 24 * time.Millisecond, rootDisp: 2 * time.Millisecond}
	ntp6 = server{host: host{a("2001:db8::123"), 200 * time.Microsecond}, stratum: 2, refid: ntp.RefIDOf(gpsSix.addr), rootDelay: 18 * time.Millisecond, rootDisp: 2 * time.Millisecond}

	legacy = server{host: host{a("192.0.2.5"), 3 * time.Millisecond}, stratum: 3, version: 3, refid: ntp.RefIDOf(ntp1.addr), rootDelay: 30 * time.Millisecond, rootDisp: 1800 * time.Millisecond, refAge: 5 * time.Hour}
	labA   = server{host: host{a("192.0.2.40"), 45 * time.Millisecond}, stratum: 4, refid: ntp.RefIDOf(a("192.0.2.41")), rootDelay: 2 * time.Millisecond, rootDisp: 40 * time.Millisecond}
	labB   = server{host: host{a("192.0.2.41"), 44 * time.Millisecond}, stratum: 5, refid: ntp.RefIDOf(a("192.0.2.40")), rootDelay: 2 * time.Millisecond, rootDisp: 41 * time.Millisecond}
	nas    = server{host: host{a("192.0.2.61"), 14 * time.Second}, stratum: 16, leap: ntp.LeapUnsync, refid: ref("INIT")}
	pool   = server{host: host{a("198.51.100.50"), -600 * time.Microsecond}, stratum: 2, refid: [4]byte{198, 51, 100, 77}, rootDelay: 30 * time.Millisecond, rootDisp: 5 * time.Millisecond}

	router  = a("192.0.2.254")
	monitor = a("192.0.2.250")
	outside = a("203.0.113.99")
	victim  = a("198.51.100.200")
	forger  = a("203.0.113.66")
	scanner = a("203.0.113.77")
)

// Frames returns the demo capture, sorted by time. It is the same on
// every call.
func Frames() []Frame {
	g := &gen{rng: rand.New(rand.NewPCG(123, 2026))} //nolint:gosec // a fixed demo, not secrets
	lan, wan := 150*time.Microsecond, 11*time.Millisecond

	// The servers keep themselves in time, over NTS.
	for i := range 10 {
		at := time.Duration(i)*64*time.Second + 3*time.Second
		for _, p := range []struct {
			c host
			s server
		}{{ntp1.host, gpsEast}, {ntp2.host, ppsWest}, {ntp3.host, gpsSouth}, {ntp1.host, ppsWest}} {
			g.exchange(exchange{at: at + g.noise(time.Second), client: p.c, srv: p.s, up: wan + g.noise(time.Millisecond), down: wan + g.noise(time.Millisecond), auth: authNTS, stratum: 2})
		}
		g.exchange(exchange{at: at + 5*time.Second, client: ntp6.host, srv: gpsSix, up: wan, down: wan, auth: authNTS, stratum: 2})
		g.exchange(exchange{at: at + 7*time.Second, client: legacy.host, srv: ntp1, up: lan, down: lan, auth: authKey, version: 3, stratum: 3, refid: ntp.RefIDOf(ntp1.addr)})
	}

	// Desktops ask all three servers with a shared key; one is 2.7 s off
	// and does without a key, one is 180 ms off, one is on Wi-Fi, one in a
	// branch office over a VPN.
	type desk struct {
		host             string
		err              time.Duration
		up, down, wobble time.Duration
		auth             int
	}
	desks := []desk{
		{"192.0.2.10", time.Millisecond, lan, lan, 0, authKey},
		{"192.0.2.11", -2 * time.Millisecond, lan, lan, 0, authKey},
		{"192.0.2.12", 500 * time.Microsecond, lan, lan, 0, authKey},
		{"192.0.2.13", 0, lan, lan, 0, authKey},
		{"192.0.2.14", 3 * time.Millisecond, lan, lan, 0, authKey},
		{"192.0.2.15", -time.Millisecond, lan, lan, 0, authKey},
		{"192.0.2.16", 2 * time.Millisecond, lan, lan, 0, authKey},
		{"192.0.2.17", -3 * time.Millisecond, lan, lan, 0, authKey},
		{"192.0.2.18", 2700 * time.Millisecond, lan, lan, 0, authNone},
		{"192.0.2.19", 180 * time.Millisecond, lan, lan, 0, authKey},
		{"192.0.2.24", 4 * time.Millisecond, 8 * time.Millisecond, 8 * time.Millisecond, 50 * time.Millisecond, authKey},
		{"192.0.2.25", -2 * time.Millisecond, 160 * time.Millisecond, 170 * time.Millisecond, 0, authKey},
	}
	for n, d := range desks {
		c := host{a(d.host), d.err}
		for i := range 10 {
			at := time.Duration(i)*64*time.Second + time.Duration(n)*1700*time.Millisecond + 10*time.Second
			for k, s := range []server{ntp1, ntp2, ntp3} {
				up, down := d.up, d.down
				if d.wobble > 0 {
					up += time.Duration(g.rng.Int64N(int64(d.wobble)))
					down += time.Duration(g.rng.Int64N(int64(d.wobble)))
				}
				g.exchange(exchange{at: at + time.Duration(k)*200*time.Millisecond + g.noise(100*time.Millisecond), client: c, srv: s, up: up, down: down, auth: d.auth,
					stratum: 3, refid: ntp.RefIDOf(ntp1.addr), lost: g.rng.IntN(60) == 0})
			}
		}
	}

	// IPv6 clients use NTS.
	for n, h := range []string{"2001:db8::20", "2001:db8::21"} {
		c := host{a(h), time.Duration(n+1) * 700 * time.Microsecond}
		for i := range 10 {
			g.exchange(exchange{at: time.Duration(i)*64*time.Second + time.Duration(n)*3*time.Second + 20*time.Second, client: c, srv: ntp6, up: lan, down: lan, auth: authNTS, stratum: 3, refid: ntp.RefIDOf(ntp6.addr)})
		}
	}

	// The lab servers peer with each other and nothing else.
	var lastB ntp.Message
	for i := range 10 {
		at := time.Duration(i)*64*time.Second + 30*time.Second
		ta := Start.Add(at + labA.err)
		peerA := ntp.Message{Version: 4, Mode: ntp.ModeSymActive, Stratum: labA.stratum, Poll: 6, RefID: labA.refid, RootDisp: ntp.ShortOf(labA.rootDisp), Xmit: ntp.TimeOf(ta)}
		pa, pb := netip.AddrPortFrom(labA.addr, ntp.Port), netip.AddrPortFrom(labB.addr, ntp.Port)
		if i > 0 {
			// A answers B's last message, which it received 64 s ago.
			peerA.Orig = lastB.Xmit
			peerA.Recv = ntp.TimeOf(Start.Add(at - 64*time.Second + 400*time.Microsecond + labA.err))
		}
		g.sign(&peerA, authKey, false)
		g.send(at, pa, pb, peerA.Marshal())
		rb := Start.Add(at + 200*time.Microsecond + labB.err)
		peerB := ntp.Message{Version: 4, Mode: ntp.ModeSymPassive, Stratum: labB.stratum, Poll: 6, RefID: labB.refid, RootDisp: ntp.ShortOf(labB.rootDisp),
			Orig: peerA.Xmit, Recv: ntp.TimeOf(rb), Xmit: ntp.TimeOf(rb.Add(50 * time.Microsecond))}
		g.sign(&peerB, authKey, false)
		lastB = peerB
		g.send(at+400*time.Microsecond, pb, pa, peerB.Marshal())
		g.exchange(exchange{at: at + 4*time.Second, client: host{a("192.0.2.42"), 46 * time.Millisecond}, srv: labA, up: lan, down: lan, stratum: 5, refid: ntp.RefIDOf(labA.addr)})
	}

	// Cameras take time from the NAS, which has none; one speaks NTP v2.
	for i := range 10 {
		at := time.Duration(i)*64*time.Second + 40*time.Second
		g.exchange(exchange{at: at, client: host{a("192.0.2.70"), 14 * time.Second}, srv: nas, up: lan, down: lan})
		g.exchange(exchange{at: at + time.Second, client: host{a("192.0.2.71"), 9 * time.Second}, srv: nas, up: lan, down: lan, version: 2})
	}

	// A printer still takes time from the legacy server, which lost its
	// upstream hours ago.
	for i := range 10 {
		g.exchange(exchange{at: time.Duration(i)*64*time.Second + 45*time.Second, client: host{a("192.0.2.80"), 4 * time.Millisecond}, srv: legacy, up: lan, down: lan, version: 3})
	}

	// A workstation configured by hand uses a public pool server.
	for i := range 10 {
		g.exchange(exchange{at: time.Duration(i)*64*time.Second + 50*time.Second, client: host{a("192.0.2.33"), time.Millisecond}, srv: pool, up: wan, down: wan, stratum: 3, refid: ntp.RefIDOf(pool.addr)})
	}

	// An IoT device polls every two seconds; ntp1 tells it to slow down.
	iot := host{a("192.0.2.30"), 30 * time.Millisecond}
	for at := 60 * time.Second; at < 240*time.Second; at += 2 * time.Second {
		e := exchange{at: at, client: iot, srv: ntp1, up: lan, down: lan}
		if at >= 90*time.Second {
			e.kiss = "RATE"
		}
		g.exchange(e)
	}
	// A guest device is refused.
	for i := range 4 {
		g.exchange(exchange{at: time.Duration(i)*64*time.Second + 70*time.Second, client: host{a("192.0.2.31"), 0}, srv: ntp2, up: lan, down: lan, kiss: "DENY"})
	}

	// An old router broadcasts time, unauthenticated.
	for i := range 10 {
		m := ntp.Message{Version: 3, Mode: ntp.ModeBroadcast, Stratum: 3, Poll: 6, RefID: ntp.RefIDOf(ntp2.addr), Xmit: ntp.TimeOf(Start.Add(time.Duration(i)*64*time.Second + 15*time.Second))}
		g.send(time.Duration(i)*64*time.Second+15*time.Second, netip.AddrPortFrom(router, ntp.Port), netip.AddrPortFrom(a("192.0.2.255"), ntp.Port), m.Marshal())
	}

	g.control()
	g.attacks()
	g.noiseTraffic()

	sort.SliceStable(g.frames, func(i, j int) bool { return g.frames[i].At < g.frames[j].At })
	return g.frames
}

// control is the monitoring host reading server state, an outsider doing
// the same, and monlist reflection off the legacy server.
func (g *gen) control() {
	ask := func(at time.Duration, from, to netip.Addr, op uint8, answer string) {
		port := g.nextPort()
		q := netip.AddrPortFrom(from, port)
		s := netip.AddrPortFrom(to, ntp.Port)
		g.send(at, q, s, ntp.Control{Version: 2, Opcode: op, Seq: port}.Marshal())
		g.send(at+300*time.Microsecond, s, q, ntp.Control{Version: 2, Response: true, Opcode: op, Seq: port, Status: 0x0615, Data: []byte(answer)}.Marshal())
	}
	vars := `version="ntpd 4.2.8p15", processor="x86_64", system="Linux", leap=00, stratum=2, precision=-23, rootdelay=23.1, rootdisp=2.0, refid=198.51.100.10`
	for i := range 5 {
		at := time.Duration(i)*120*time.Second + 25*time.Second
		ask(at, monitor, ntp1.addr, ntp.OpReadVar, vars)
		ask(at+time.Second, monitor, ntp2.addr, ntp.OpReadVar, vars)
	}
	ask(150*time.Second, outside, legacy.addr, ntp.OpReadVar, vars)
	ask(151*time.Second, outside, legacy.addr, ntp.OpReadStat, "")
	// Monlist requests from the outsider with the victim's address as
	// source; each comes back as six full packets.
	for i := range 20 {
		at := 300*time.Second + time.Duration(i)*3*time.Second
		v, s := netip.AddrPortFrom(victim, 80), netip.AddrPortFrom(legacy.addr, ntp.Port)
		g.send(at, v, s, ntp.Private{Version: 2, Impl: 3, Request: ntp.ReqMonGetList1, Data: make([]byte, 40)}.Marshal())
		for j := range 6 {
			g.send(at+time.Duration(j+1)*200*time.Microsecond, s, v, ntp.Private{Version: 2, Response: true, More: j < 5, Impl: 3, Request: ntp.ReqMonGetList1,
				Items: 6, ItemSize: 72, Data: g.bytes(432)}.Marshal())
		}
	}
}

// attacks forges replies to two desktops and scans the servers.
func (g *gen) attacks() {
	// Replies in ntp1's name that answer nothing, three hours fast.
	for i := range 6 {
		at := 400*time.Second + time.Duration(i)*1500*time.Millisecond
		now := Start.Add(at)
		m := ntp.Message{Version: 4, Mode: ntp.ModeServer, Stratum: 1, RefID: ref("GPS"), Orig: ntp.TimeOf(now.Add(-time.Duration(g.rng.Int64N(int64(time.Hour))))),
			Recv: ntp.TimeOf(now.Add(3 * time.Hour)), Xmit: ntp.TimeOf(now.Add(3 * time.Hour))}
		g.send(at, netip.AddrPortFrom(ntp1.addr, ntp.Port), netip.AddrPortFrom(a("192.0.2.12"), 123), m.Marshal())
	}
	// And from the forger itself, to a desktop that never asked it.
	for i := range 3 {
		at := 430*time.Second + time.Duration(i)*time.Second
		now := Start.Add(at)
		m := ntp.Message{Version: 4, Mode: ntp.ModeServer, Stratum: 1, RefID: ref("GPS"), Orig: ntp.TimeOf(now), Recv: ntp.TimeOf(now.Add(-2 * time.Hour)), Xmit: ntp.TimeOf(now.Add(-2 * time.Hour))}
		g.send(at, netip.AddrPortFrom(forger, ntp.Port), netip.AddrPortFrom(a("192.0.2.13"), 123), m.Marshal())
	}
	// A scanner sends junk to port 123.
	for i, b := range [][]byte{make([]byte, 48), append([]byte{0x3b}, make([]byte, 47)...), {0xe3, 0x00, 0x04}, []byte("GET / HTTP/1.0\r\n\r\n")} {
		for k, s := range []netip.Addr{ntp1.addr, ntp2.addr, ntp3.addr} {
			g.send(450*time.Second+time.Duration(i*3+k)*100*time.Millisecond, netip.AddrPortFrom(scanner, 61000), netip.AddrPortFrom(s, ntp.Port), b)
		}
	}
}

// noiseTraffic is other UDP on the same mirror port, which tickwise skips.
func (g *gen) noiseTraffic() {
	for i := range 30 {
		at := time.Duration(i) * 20 * time.Second
		q := netip.AddrPortFrom(a("192.0.2.10"), g.nextPort())
		dns := netip.AddrPortFrom(a("192.0.2.53"), 53)
		g.send(at+time.Second, q, dns, g.bytes(40))
		g.send(at+time.Second+time.Millisecond, dns, q, g.bytes(90))
	}
}

// WritePcap writes the demo capture as a classic pcap file and returns the
// number of frames written.
func WritePcap(w io.Writer) (int, error) {
	pw, err := pcap.NewWriter(w, pcap.LinkEthernet)
	if err != nil {
		return 0, err
	}
	frames := Frames()
	for _, f := range frames {
		if err := pw.Write(Start.Add(f.At), f.Data); err != nil {
			return 0, err
		}
	}
	return len(frames), nil
}

// Replay hands the demo frames to fn in step with a host running speed
// times faster than real time, returning after the last frame or when ctx
// is done. It is the live source for the panel's demo mode.
func Replay(ctx context.Context, speed float64, fn func(pcap.Packet)) {
	if speed <= 0 {
		speed = 1
	}
	begin := time.Now()
	for _, f := range Frames() {
		due := begin.Add(time.Duration(float64(f.At) / speed))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fn(pcap.Packet{Time: Start.Add(f.At), Data: f.Data, OrigLen: len(f.Data), Link: pcap.LinkEthernet})
	}
}
