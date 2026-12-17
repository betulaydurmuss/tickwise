package clock

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/tickwise/internal/ntp"
	"github.com/betulaydurmuss/tickwise/internal/packet"
	"github.com/betulaydurmuss/tickwise/internal/pcap"
	"github.com/betulaydurmuss/tickwise/internal/policy"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// world sends NTP traffic through an auditor. Every host has a clock
// error; the capture sits beside the clients.
type world struct {
	t   *testing.T
	a   *Auditor
	seq uint16
}

func newWorld(t *testing.T, mod func(*Options)) *world {
	t.Helper()
	o := DefaultOptions()
	if mod != nil {
		mod(&o)
	}
	if err := o.Check(); err != nil {
		t.Fatal(err)
	}
	return &world{t: t, a: New(o)}
}

func (w *world) send(at time.Duration, src, dst netip.Addr, sport, dport uint16, payload []byte) {
	w.t.Helper()
	b := packet.IP(packet.Spec{Src: netip.AddrPortFrom(src, sport), Dst: netip.AddrPortFrom(dst, dport), Payload: payload})
	p, err := packet.Decode(pcap.LinkRaw, b)
	if err != nil {
		w.t.Fatal(err)
	}
	w.a.Add(p, t0.Add(at))
}

// srv is how a server answers.
type srv struct {
	err     time.Duration
	stratum uint8
	leap    uint8
	refid   [4]byte
	kiss    string
	rootDel time.Duration
	rootDis time.Duration
	refAge  time.Duration
	auth    bool
}

func gps() [4]byte { return [4]byte{'G', 'P', 'S', 0} }

// exchange has a client with clock error cerr ask a server; owd is the
// one-way delay.
func (w *world) exchange(at time.Duration, client, server netip.Addr, cerr, owd time.Duration, s srv) {
	w.t.Helper()
	w.seq++
	now := t0.Add(at)
	req := ntp.Message{Version: 4, Mode: ntp.ModeClient, Poll: 6, Xmit: ntp.TimeOf(now.Add(cerr))}
	if s.auth {
		req.HasMAC, req.KeyID, req.Digest = true, 1, make([]byte, 20)
	}
	w.send(at, client, server, 40000+w.seq%1000, ntp.Port, req.Marshal())
	recv := now.Add(owd + s.err)
	stratum := s.stratum
	if stratum == 0 && s.kiss == "" {
		stratum = 2
	}
	rep := ntp.Message{
		Leap: s.leap, Version: 4, Mode: ntp.ModeServer, Stratum: stratum, Poll: 6, Precision: -20,
		RootDelay: ntp.ShortOf(s.rootDel), RootDisp: ntp.ShortOf(s.rootDis), RefID: s.refid,
		Ref: ntp.TimeOf(recv.Add(-s.refAge - time.Second)), Orig: req.Xmit, Recv: ntp.TimeOf(recv), Xmit: ntp.TimeOf(recv.Add(time.Millisecond)),
	}
	if s.kiss != "" {
		copy(rep.RefID[:], s.kiss)
	}
	if s.auth {
		rep.HasMAC, rep.KeyID, rep.Digest = true, 1, make([]byte, 20)
	}
	w.send(at+2*owd+time.Millisecond, server, client, ntp.Port, 40000+w.seq%1000, rep.Marshal())
}

func codes(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Code+"@"+f.Subject)
	}
	return out
}

func has(t *testing.T, fs []Finding, code, subject string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.Code == code && f.Subject == subject {
			return f
		}
	}
	t.Fatalf("no %s on %s in %v", code, subject, codes(fs))
	return Finding{}
}

func hasNot(t *testing.T, fs []Finding, code string) {
	t.Helper()
	for _, f := range fs {
		if f.Code == code {
			t.Fatalf("unexpected %s: %+v", code, f)
		}
	}
}

func near(d, want, tol time.Duration) bool { return d >= want-tol && d <= want+tol }

var (
	s1, s2, s3 = addr("192.0.2.1"), addr("192.0.2.2"), addr("192.0.2.3")
	c1, c2, c3 = addr("192.0.2.10"), addr("192.0.2.11"), addr("192.0.2.12")
)

func TestOptionsCheck(t *testing.T) {
	if err := DefaultOptions().Check(); err != nil {
		t.Fatal(err)
	}
	for _, mod := range []func(*Options){
		func(o *Options) { o.OffsetBad = o.OffsetWarn },
		func(o *Options) { o.JitterWarn = 0 },
		func(o *Options) { o.FastPoll = 0 },
		func(o *Options) { o.AmplifyFactor = 1 },
		func(o *Options) { o.MaxSamples = 4 },
	} {
		o := DefaultOptions()
		mod(&o)
		if o.Check() == nil {
			t.Error("bad options accepted")
		}
	}
}

func TestOffsetsAgainstConsensus(t *testing.T) {
	w := newWorld(t, nil)
	errs := map[netip.Addr]time.Duration{s1: 0, s2: 2 * time.Millisecond, s3: -time.Millisecond}
	for i := range 10 {
		at := time.Duration(i) * 64 * time.Second
		for s, e := range errs {
			w.exchange(at, c1, s, 50*time.Millisecond, 5*time.Millisecond, srv{err: e, refid: [4]byte{198, 51, 100, 1}})
			w.exchange(at+time.Second, c2, s, -3*time.Millisecond, 20*time.Millisecond, srv{err: e, refid: [4]byte{198, 51, 100, 1}})
		}
	}
	sum := w.a.Summary()
	if !sum.HasConsensus || !near(sum.Consensus, 0, 100*time.Microsecond) || sum.Matched != 60 || sum.Bogus != 0 || sum.Servers != 3 || sum.Clients != 2 {
		t.Fatalf("%+v", sum)
	}
	c, ok := w.a.Client(c1)
	if !ok || !c.HasOffset || !near(c.Offset, 50*time.Millisecond, 200*time.Microsecond) || !near(c.Delay, 10*time.Millisecond, 100*time.Microsecond) || len(c.Points) != 30 {
		t.Fatalf("%+v", c)
	}
	s, ok := w.a.Server(s2)
	if !ok || !s.HasOffset || !near(s.Offset, 2*time.Millisecond, 100*time.Microsecond) || s.Clients != 2 || s.Samples != 20 || s.RefID != "198.51.100.1" || s.Stratum != 2 {
		t.Fatalf("%+v", s)
	}
	if s.Jitter > 100*time.Microsecond || len(s.Points) != 20 {
		t.Fatal(s.Jitter, len(s.Points))
	}
	cs := w.a.Clients()
	if len(cs) != 2 || cs[0].Addr != c1 || len(cs[0].Points) != 0 {
		t.Fatalf("%+v", cs)
	}
	if ps := w.a.Pairs(c1); len(ps) != 3 || ps[0].Requests != 10 || ps[0].Replies != 10 || ps[0].Poll != 64*time.Second || ps[0].Auth != "none" {
		t.Fatalf("%+v", ps)
	}
	if ps := w.a.Pairs(s1); len(ps) != 2 || ps[0].Client != c1.String() {
		t.Fatalf("%+v", ps)
	}
	if len(w.a.Traces()) != 2 {
		t.Fatal("traces")
	}
	if _, ok := w.a.Client(addr("192.0.2.99")); ok {
		t.Fatal("unknown client")
	}
	if _, ok := w.a.Server(addr("192.0.2.99")); ok {
		t.Fatal("unknown server")
	}
	if fs := w.a.Findings(); len(fs) != 0 {
		t.Fatal(codes(fs))
	}
}

func TestCaptureClockDropsOut(t *testing.T) {
	// Every host is 3 s ahead of the capture; nothing is wrong.
	w := newWorld(t, nil)
	for i := range 5 {
		for _, s := range []netip.Addr{s1, s2, s3} {
			w.exchange(time.Duration(i)*64*time.Second, c1, s, 3*time.Second, 2*time.Millisecond, srv{err: 3 * time.Second})
		}
	}
	sum := w.a.Summary()
	if !near(sum.Consensus, 3*time.Second, time.Millisecond) {
		t.Fatal(sum.Consensus)
	}
	hasNot(t, w.a.Findings(), "clock-error")
	hasNot(t, w.a.Findings(), "falseticker")
}

func TestFalsetickerAndClockError(t *testing.T) {
	w := newWorld(t, nil)
	errs := map[netip.Addr]time.Duration{s1: 0, s2: time.Millisecond, s3: 900 * time.Millisecond}
	for i := range 6 {
		at := time.Duration(i) * 64 * time.Second
		for s, e := range errs {
			w.exchange(at, c1, s, 2*time.Second, 3*time.Millisecond, srv{err: e})
			w.exchange(at+time.Second, c2, s, 200*time.Millisecond, 3*time.Millisecond, srv{err: e})
			w.exchange(at+2*time.Second, c3, s, 0, 3*time.Millisecond, srv{err: e})
		}
	}
	fs := w.a.Findings()
	f := has(t, fs, "falseticker", s3.String())
	if !strings.Contains(f.Detail, "+899ms from the consensus of 3 servers") {
		t.Fatal(f.Detail)
	}
	if f := has(t, fs, "clock-error", c1.String()); !strings.Contains(f.Detail, "+2.00s") {
		t.Fatal(f.Detail)
	}
	has(t, fs, "offset", c2.String())
	for _, f := range fs {
		if f.Subject == c3.String() {
			t.Fatalf("c3 is fine: %+v", f)
		}
	}
	if fs[0].Level != Bad {
		t.Fatal("worst first")
	}
	if c, _ := w.a.Client(c3); c.Worst != "" || !near(c.Offset, 0, time.Millisecond) {
		t.Fatalf("%+v", c)
	}
	if s, _ := w.a.Server(s3); s.Worst != Bad {
		t.Fatal(s.Worst)
	}
}

func TestKissAndUnsynced(t *testing.T) {
	w := newWorld(t, nil)
	w.exchange(0, c1, s1, 0, time.Millisecond, srv{kiss: "RATE"})
	w.exchange(time.Second, c2, s1, 0, time.Millisecond, srv{kiss: "DENY"})
	w.exchange(2*time.Second, c2, s1, 0, time.Millisecond, srv{kiss: "RSTR"})
	w.exchange(3*time.Second, c3, s1, 0, time.Millisecond, srv{kiss: "INIT"})
	for i := range 3 {
		w.exchange(time.Duration(4+i)*time.Second, c3, s2, 0, time.Millisecond, srv{stratum: 16, leap: ntp.LeapUnsync})
	}
	fs := w.a.Findings()
	has(t, fs, "kiss-rate", c1.String())
	if f := has(t, fs, "kiss-deny", c2.String()); f.Count != 2 || !strings.Contains(f.Detail, "RSTR") {
		t.Fatalf("%+v", f)
	}
	has(t, fs, "kiss", c3.String())
	if f := has(t, fs, "unsynced-server", s2.String()); f.Count != 3 {
		t.Fatal(f.Count)
	}
	s, _ := w.a.Server(s1)
	if s.Kisses["DENY"] != 1 || s.Kisses["RSTR"] != 1 || s.Samples != 0 {
		t.Fatalf("%+v", s)
	}
	if w.a.Summary().HasConsensus {
		t.Fatal("no sample should count")
	}
}

func TestSpoofedReplies(t *testing.T) {
	w := newWorld(t, nil)
	w.exchange(0, c1, s1, 0, time.Millisecond, srv{})
	forged := func(at time.Duration, from, to netip.Addr) {
		m := ntp.Message{Version: 4, Mode: ntp.ModeServer, Stratum: 1, RefID: gps(), Orig: ntp.TimeOf(t0.Add(-time.Hour)), Recv: ntp.TimeOf(t0.Add(at)), Xmit: ntp.TimeOf(t0.Add(at + 3*time.Hour))}
		w.send(at, from, to, ntp.Port, 40999, m.Marshal())
	}
	// Before the match window ends, a reply may answer a request sent
	// before the capture began.
	forged(time.Second, s2, c2)
	for i := range 4 {
		forged(time.Duration(20+i)*time.Second, s1, c1)
	}
	for i := range 3 {
		forged(time.Duration(30+i)*time.Second, addr("203.0.113.66"), c2)
	}
	fs := w.a.Findings()
	if f := has(t, fs, "spoofed-reply", c1.String()); f.Count != 4 || !strings.Contains(f.Detail, "matches no request") {
		t.Fatalf("%+v", f)
	}
	if f := has(t, fs, "spoofed-reply", c2.String()); f.Count != 3 || !strings.Contains(f.Detail, "never asked 203.0.113.66") {
		t.Fatalf("%+v", f)
	}
	if s := w.a.Summary(); s.Bogus != 7 || s.Matched != 1 {
		t.Fatalf("%+v", s)
	}
	// A late reply, after the match window, does not match either.
	w.exchange(100*time.Second, c3, s1, 0, 6*time.Second, srv{})
	if s := w.a.Summary(); s.Matched != 1 {
		t.Fatal(s.Matched)
	}
}

func TestControlMonlistAndAmplification(t *testing.T) {
	pol, err := policy.Load(strings.NewReader("control 192.0.2.0/28\n"), "p")
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, func(o *Options) { o.Policy = pol })
	victim, mgmt := addr("198.51.100.200"), addr("192.0.2.5")
	ask := func(at time.Duration, from netip.Addr, op uint8) {
		w.send(at, from, s1, 50000, ntp.Port, ntp.Control{Version: 2, Opcode: op}.Marshal())
		w.send(at+time.Millisecond, s1, from, ntp.Port, 50000, ntp.Control{Version: 2, Response: true, Opcode: op, Data: []byte("version=\"ntpd 4.2.8\"")}.Marshal())
	}
	ask(0, mgmt, ntp.OpReadVar)
	ask(time.Second, addr("203.0.113.9"), ntp.OpReadVar)
	ask(2*time.Second, addr("203.0.113.9"), ntp.OpReadStat)
	for i := range 10 {
		at := time.Duration(10+i) * time.Second
		w.send(at, victim, s2, 50001, ntp.Port, ntp.Private{Version: 2, Impl: 3, Request: ntp.ReqMonGetList1, Data: make([]byte, 40)}.Marshal())
		for j := range 6 {
			w.send(at+time.Duration(j)*time.Millisecond, s2, victim, ntp.Port, 50001, ntp.Private{Version: 2, Response: true, More: j < 5, Impl: 3, Request: ntp.ReqMonGetList1, Items: 6, ItemSize: 72, Data: make([]byte, 432)}.Marshal())
		}
	}
	fs := w.a.Findings()
	if f := has(t, fs, "control-query", s1.String()); f.Count != 2 || !strings.Contains(f.Detail, "readstat from 203.0.113.9") {
		t.Fatalf("%+v", f)
	}
	if f := has(t, fs, "monlist", s2.String()); f.Count != 60 {
		t.Fatal(f.Count)
	}
	if f := has(t, fs, "amplification", s2.String()); !strings.Contains(f.Detail, "to 198.51.100.200") {
		t.Fatal(f.Detail)
	}
	if s, _ := w.a.Server(s2); s.Control != 60 || s.Replies != 0 {
		t.Fatalf("%+v", s)
	}
	// Without a policy every answered control query counts.
	w2 := newWorld(t, nil)
	w2.send(0, mgmt, s1, 50000, ntp.Port, ntp.Control{Version: 2, Opcode: ntp.OpReadVar}.Marshal())
	w2.send(time.Millisecond, s1, mgmt, ntp.Port, 50000, ntp.Control{Version: 2, Response: true, Opcode: ntp.OpReadVar}.Marshal())
	has(t, w2.a.Findings(), "control-query", s1.String())
}

const sitePolicy = `server 192.0.2.1 name ntp1 stratum 2
server 192.0.2.2 name ntp2 stratum 2
max-offset 10ms
max-jitter 5ms
max-delay 30ms
max-distance 100ms
auth symmetric
`

func TestPolicy(t *testing.T) {
	pol, err := policy.Load(strings.NewReader(sitePolicy), "site")
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, func(o *Options) { o.Policy = pol })
	for i := range 5 {
		at := time.Duration(i) * 64 * time.Second
		w.exchange(at, c1, s1, 20*time.Millisecond, 2*time.Millisecond, srv{auth: true})
		w.exchange(at, c1, s2, 20*time.Millisecond, 2*time.Millisecond, srv{stratum: 3, auth: true, rootDel: 300 * time.Millisecond})
		w.exchange(at, c2, s3, 0, 20*time.Millisecond, srv{})
	}
	fs := w.a.Findings()
	has(t, fs, "offset", c1.String())
	has(t, fs, "unknown-server", s3.String())
	has(t, fs, "policy-drift", s2.String())
	has(t, fs, "root-distance", s2.String())
	has(t, fs, "delay", c2.String())
	hasNot(t, fs, "no-auth")
	s, _ := w.a.Server(s1)
	if s.Name != "ntp1" || s.Label() != "ntp1" || s.Policy != "listed" || s.Auth != "symmetric" {
		t.Fatalf("%+v", s)
	}
	if s, _ := w.a.Server(s3); s.Policy != "unlisted" {
		t.Fatal(s.Policy)
	}
	// c3 asks a listed server without authentication.
	w.exchange(400*time.Second, c3, s1, 0, 2*time.Millisecond, srv{})
	if f := has(t, w.a.Findings(), "no-auth", c3.String()); !strings.Contains(f.Detail, "with no authentication; the policy requires symmetric") {
		t.Fatal(f.Detail)
	}
}

func TestPollJitterAndDelay(t *testing.T) {
	w := newWorld(t, nil)
	for i := range 20 {
		at := time.Duration(i) * 2 * time.Second
		w.exchange(at, c1, s1, 0, time.Millisecond, srv{})
	}
	for i := range 10 {
		at := time.Duration(i) * 64 * time.Second
		swing := 40 * time.Millisecond
		if i%2 == 0 {
			swing = -swing
		}
		w.exchange(at, c2, s1, swing, 200*time.Millisecond, srv{})
	}
	fs := w.a.Findings()
	if f := has(t, fs, "fast-poll", c1.String()); !strings.Contains(f.Detail, "every 2.00s") && !strings.Contains(f.Detail, "every 2s") {
		t.Fatal(f.Detail)
	}
	has(t, fs, "jitter", c2.String())
	if f := has(t, fs, "delay", c2.String()); !strings.Contains(f.Detail, "400ms") {
		t.Fatal(f.Detail)
	}
}

func TestServerState(t *testing.T) {
	w := newWorld(t, nil)
	w.exchange(0, c1, s1, 0, time.Millisecond, srv{leap: ntp.LeapAdd, refid: gps(), stratum: 1})
	w.exchange(time.Second, c1, s2, 0, time.Millisecond, srv{rootDis: 2 * time.Second})
	w.exchange(2*time.Second, c1, s3, 0, time.Millisecond, srv{refAge: 3 * time.Hour})
	fs := w.a.Findings()
	has(t, fs, "leap-pending", s1.String())
	has(t, fs, "root-distance", s2.String())
	if f := has(t, fs, "stale-reference", s3.String()); !strings.Contains(f.Detail, "3 hours") {
		t.Fatal(f.Detail)
	}
	s, _ := w.a.Server(s1)
	if s.RefID != "GPS" || s.Leap != ntp.LeapAdd || s.Stratum != 1 {
		t.Fatalf("%+v", s)
	}
	if ss := w.a.Servers(); ss[0].Addr != s1 {
		t.Fatal("stratum 1 first")
	}
}

func TestMessagesOfEveryKind(t *testing.T) {
	w := newWorld(t, nil)
	b1, b2 := addr("192.0.2.50"), addr("192.0.2.51")
	// Malformed, old and odd messages.
	w.send(0, c1, s1, 40000, ntp.Port, nil)
	w.send(time.Second, c1, s1, 40000, ntp.Port, make([]byte, 48))                                               // mode 0
	w.send(2*time.Second, c1, s1, 40000, ntp.Port, append([]byte{0x3b}, make([]byte, 47)...))                    // version 7
	w.send(3*time.Second, c1, s1, 40000, ntp.Port, ntp.Message{Version: 4, Mode: ntp.ModeClient}.Marshal()[:30]) // short
	w.send(4*time.Second, s2, c2, ntp.Port, 40000, []byte{0x16, 0x00})                                           // short control
	w.send(5*time.Second, s2, c2, ntp.Port, 40000, []byte{0x17, 0x00})                                           // short private
	w.send(6*time.Second, c3, s1, 40000, ntp.Port, ntp.Message{Version: 2, Mode: ntp.ModeClient, Xmit: 1}.Marshal())
	w.send(7*time.Second, s3, addr("192.0.2.255"), ntp.Port, ntp.Port, ntp.Message{Version: 4, Mode: ntp.ModeBroadcast, Stratum: 2}.Marshal())
	w.send(8*time.Second, c1, c2, 40000, 40001, []byte("not ntp"))
	// Symmetric peers.
	ta := ntp.TimeOf(t0.Add(10 * time.Second))
	w.send(10*time.Second, b1, b2, ntp.Port, ntp.Port, ntp.Message{Version: 4, Mode: ntp.ModeSymActive, Stratum: 2, Xmit: ta}.Marshal())
	tb := ntp.TimeOf(t0.Add(10*time.Second + 2*time.Millisecond))
	w.send(10*time.Second+3*time.Millisecond, b2, b1, ntp.Port, ntp.Port, ntp.Message{Version: 4, Mode: ntp.ModeSymPassive, Stratum: 2, Orig: ta, Recv: tb, Xmit: tb}.Marshal())
	// A capture that kept only the header of an NTS request.
	nts := ntp.Message{Version: 4, Mode: ntp.ModeClient, Xmit: 5, Ext: []ntp.Extension{{Type: ntp.ExtUniqueID, Body: make([]byte, 32)}}}.Marshal()
	p, _ := packet.Decode(pcap.LinkRaw, packet.IP(packet.Spec{Src: netip.AddrPortFrom(c3, 40000), Dst: netip.AddrPortFrom(s1, ntp.Port), Payload: nts})[:28+48])
	w.a.Add(p, t0.Add(11*time.Second))
	p, _ = packet.Decode(pcap.LinkRaw, packet.IP(packet.Spec{Src: netip.AddrPortFrom(c3, 40000), Dst: netip.AddrPortFrom(s1, ntp.Port), Payload: nts})[:28+20])
	w.a.Add(p, t0.Add(12*time.Second))

	fs := w.a.Findings()
	if f := has(t, fs, "malformed", c1.String()); f.Count != 4 {
		t.Fatalf("%+v", f)
	}
	if f := has(t, fs, "malformed", s2.String()); f.Kind != KindServer || f.Count != 2 {
		t.Fatalf("%+v", f)
	}
	has(t, fs, "old-version", c3.String())
	if f := has(t, fs, "broadcast", s3.String()); !strings.Contains(f.Detail, "without authentication") {
		t.Fatal(f.Detail)
	}
	if f := has(t, fs, "symmetric", b1.String()); !strings.Contains(f.Detail, "peers with 192.0.2.51") {
		t.Fatal(f.Detail)
	}
	s := w.a.Summary()
	if s.Messages != 12 || s.Modes["broadcast"] != 1 || s.Modes["symmetric active"] != 1 || s.Cut != 1 {
		t.Fatalf("%+v", s)
	}
	if c, _ := w.a.Client(c3); c.Requests != 2 || c.Version != 4 {
		t.Fatalf("%+v", c)
	}
	if b, _ := w.a.Server(b2); !slices.Contains(b.Modes, "symmetric") {
		t.Fatalf("%+v", b)
	}
}

func TestTreeAndLoop(t *testing.T) {
	w := newWorld(t, nil)
	loopA, loopB := addr("192.0.2.40"), addr("192.0.2.41")
	v6, v6up, c6 := addr("2001:db8::123"), addr("2001:db8::1"), addr("2001:db8::10")
	for i := range 3 {
		at := time.Duration(i) * 64 * time.Second
		w.exchange(at, s2, s1, 0, time.Millisecond, srv{stratum: 1, refid: gps()})
		w.exchange(at, v6, v6up, 0, time.Millisecond, srv{stratum: 1, refid: [4]byte{'P', 'P', 'S', 0}})
		w.exchange(at, c6, v6, 0, time.Millisecond, srv{refid: ntp.RefIDOf(v6up), stratum: 2})
		w.exchange(at, c6, v6up, 0, time.Millisecond, srv{stratum: 1, refid: [4]byte{'P', 'P', 'S', 0}})
		w.exchange(at, c1, s2, 0, time.Millisecond, srv{refid: ntp.RefIDOf(s1), stratum: 2})
		w.exchange(at, c2, s3, 0, time.Millisecond, srv{refid: [4]byte{198, 51, 100, 7}, stratum: 2})
		w.exchange(at, c3, loopA, 0, time.Millisecond, srv{refid: ntp.RefIDOf(loopB), stratum: 4})
		w.exchange(at, c3, loopB, 0, time.Millisecond, srv{refid: ntp.RefIDOf(loopA), stratum: 5})
	}
	// c6 names v6 as its source in its own requests.
	req := ntp.Message{Version: 4, Mode: ntp.ModeClient, Stratum: 3, RefID: ntp.RefIDOf(v6), Xmit: 77}
	w.send(300*time.Second, c6, v6, 40000, ntp.Port, req.Marshal())

	tr := w.a.Tree()
	ids := map[string]Node{}
	for _, n := range tr.Nodes {
		ids[n.ID] = n
	}
	if ids["clock:192.0.2.1"].Label != "GPS" || ids["clock:192.0.2.1"].Kind != NodeRefclock || ids["ext:198.51.100.7"].Stratum != 1 || ids["192.0.2.10"].Stratum != 3 || ids["2001:db8::10"].Stratum != 3 {
		t.Fatalf("%+v", tr.Nodes)
	}
	if ids["192.0.2.12"].Stratum != 5 || ids["2001:db8::123"].Kind != NodeServer {
		t.Fatalf("%+v", tr.Nodes)
	}
	edges := map[string]string{}
	for _, e := range tr.Edges {
		edges[e.From+">"+e.To] = e.Kind
	}
	for k, want := range map[string]string{
		"192.0.2.1>clock:192.0.2.1": "sync", "192.0.2.2>192.0.2.1": "sync", "2001:db8::123>2001:db8::1": "sync",
		"2001:db8::10>2001:db8::123": "sync", "2001:db8::10>2001:db8::1": "poll", "192.0.2.10>192.0.2.2": "sync", "192.0.2.11>192.0.2.3": "sync",
		"192.0.2.3>ext:198.51.100.7": "sync",
	} {
		if edges[k] != want {
			t.Errorf("%s: %q, want %q in %v", k, edges[k], want, edges)
		}
	}
	fs := w.a.Findings()
	if f := has(t, fs, "stratum-loop", loopA.String()); f.Detail != "192.0.2.40 → 192.0.2.41 → 192.0.2.40" {
		t.Fatal(f.Detail)
	}
	has(t, fs, "stratum-loop", loopB.String())
	if s, _ := w.a.Server(v6); s.Upstream != "2001:db8::1" || s.Stratum != 2 {
		t.Fatal(s.Upstream)
	}
}

func TestLimits(t *testing.T) {
	w := newWorld(t, func(o *Options) {
		o.MaxClients, o.MaxServers, o.MaxFindings, o.MaxPending, o.MaxSamples = 2, 1, 1, 1, 8
	})
	for i := range 12 {
		at := time.Duration(i) * 64 * time.Second
		w.exchange(at, c1, s1, 0, time.Millisecond, srv{kiss: "RATE"})
		w.exchange(at, c2, s1, 0, time.Millisecond, srv{})
		w.exchange(at, c2, s2, 0, time.Millisecond, srv{})
		w.exchange(at, c3, s1, 0, time.Millisecond, srv{})
	}
	s := w.a.Summary()
	if s.Clients != 2 || s.Servers != 1 || s.DroppedClients == 0 || s.DroppedServers == 0 {
		t.Fatalf("%+v", s)
	}
	if ps := w.a.Pairs(c2); len(ps) != 2 || ps[0].Samples > 8 {
		t.Fatalf("%+v", ps)
	}
	before := s.DroppedFindings
	w.send(time.Hour, c1, s1, 40000, ntp.Port, nil)
	if w.a.Summary().DroppedFindings != before+1 {
		t.Fatal("findings bound")
	}
	// Requests beyond the pending bound are counted.
	w2 := newWorld(t, func(o *Options) { o.MaxPending = 1 })
	for i := range 3 {
		w2.send(time.Duration(i)*time.Millisecond, c1, s1, 40000, ntp.Port, ntp.Message{Version: 4, Mode: ntp.ModeClient, Xmit: ntp.Time(i + 1)}.Marshal())
	}
	if w2.a.Summary().DroppedPending != 2 {
		t.Fatal(w2.a.Summary().DroppedPending)
	}
	w2.send(time.Minute, c1, s1, 40000, ntp.Port, ntp.Message{Version: 4, Mode: ntp.ModeClient, Xmit: 9}.Marshal())
	if w2.a.Summary().DroppedPending != 2 {
		t.Fatal("expired requests make room")
	}
}

func TestLearn(t *testing.T) {
	w := newWorld(t, nil)
	errs := map[netip.Addr]time.Duration{s1: 0, s2: time.Millisecond, s3: 900 * time.Millisecond}
	for i := range 4 {
		at := time.Duration(i) * 64 * time.Second
		for s, e := range errs {
			w.exchange(at, c1, s, 0, time.Millisecond, srv{err: e, auth: true, stratum: 2})
		}
		w.exchange(at, c2, addr("192.0.2.4"), 0, time.Millisecond, srv{stratum: 16, leap: ntp.LeapUnsync, auth: true})
	}
	w.send(time.Hour, addr("192.0.2.5"), addr("192.0.2.6"), 1, ntp.Port, ntp.Control{Version: 2, Opcode: 2}.Marshal())
	w.send(time.Hour, addr("192.0.2.6"), addr("192.0.2.5"), ntp.Port, 1, ntp.Control{Version: 2, Response: true, Opcode: 2}.Marshal())
	d := w.a.Learn()
	if len(d.Policy.Servers) != 2 || d.Policy.Servers[0].Addr != s1 || d.Policy.Servers[1].MaxStratum != 2 || d.Policy.Auth != "symmetric" {
		t.Fatalf("%+v", d.Policy)
	}
	want := []Skip{{"192.0.2.3", "falseticker finding"}, {"192.0.2.4", "unsynced-server finding"}, {"192.0.2.6", "served no client in client mode"}}
	if !slices.Equal(d.Skipped, want) {
		t.Fatalf("%+v", d.Skipped)
	}
	var b strings.Builder
	if err := policy.Format(&b, d.Policy, "learned"); err != nil || !strings.Contains(b.String(), "server 192.0.2.1 stratum 2\n") {
		t.Fatal(b.String(), err)
	}
}

func TestFormatting(t *testing.T) {
	for d, want := range map[time.Duration]string{
		500 * time.Microsecond: "500µs", 2500 * time.Microsecond: "2.50ms", 250 * time.Millisecond: "250ms", 1500 * time.Millisecond: "1.50s",
	} {
		if Short(d) != want {
			t.Errorf("%s: %s", d, Short(d))
		}
	}
	if Signed(-3*time.Millisecond) != "−3.00ms" || Signed(time.Second) != "+1.00s" {
		t.Fatal(Signed(-3 * time.Millisecond))
	}
	if Dur(3*24*time.Hour) != "3 days" || Dur(5*time.Hour) != "5 hours" || Dur(10*time.Minute) != "10 minutes" || Dur(30*time.Second) != "30 s" {
		t.Fatal("dur")
	}
	if Rank(Bad) <= Rank(Warn) || Rank(Warn) <= Rank(Info) || Rank("x") != 0 {
		t.Fatal("rank")
	}
	if CheckFor("nope").Level != Warn || CheckFor("monlist").Level != Bad {
		t.Fatal("catalog")
	}
	if len(Checks) != 25 {
		t.Fatal(len(Checks))
	}
}
