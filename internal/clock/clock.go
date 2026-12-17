// Package clock is the engine of tickwise. It reads the NTP messages of a
// capture, pairs each reply with the request it answers, works out the
// offset and delay of every exchange, keeps the servers and clients heard
// and raises findings, on its own or against a policy.
//
// Offsets are measured twice for every exchange. Between client and
// server, from the four timestamps as a client would, with the time the
// reply took on the wire standing in for the client's own receive stamp;
// and between the server and the capture's clock, from the two capture
// times. The second lets servers be compared with each other: the median
// of all servers is the consensus, and each client and server is shown
// against it, so the capture host's own clock drops out.
package clock

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/betulaydurmuss/tickwise/internal/ntp"
	"github.com/betulaydurmuss/tickwise/internal/packet"
	"github.com/betulaydurmuss/tickwise/internal/policy"
)

// Options tune the engine.
type Options struct {
	Policy *policy.Policy
	// OffsetWarn and OffsetBad are how far a client may be from the
	// consensus; the policy's max-offset replaces OffsetWarn.
	OffsetWarn, OffsetBad time.Duration
	// JitterWarn, DelayWarn and DistanceWarn are replaced by the policy's
	// max-jitter, max-delay and max-distance.
	JitterWarn, DelayWarn, DistanceWarn time.Duration
	// Falseticker is how far a server may be from the consensus of at
	// least three servers.
	Falseticker time.Duration
	// FastPoll is the shortest steady poll interval that is not too fast.
	FastPoll time.Duration
	// MatchWindow is how long a request waits for its reply.
	MatchWindow time.Duration
	// SpoofCount replies matching no request make a spoofed-reply finding.
	SpoofCount int
	// AmplifyBytes and AmplifyFactor: control responses of at least this
	// many bytes and this many times the requests are amplification.
	AmplifyBytes, AmplifyFactor int
	// Maximums bound memory; what comes after is counted, not stored.
	MaxServers, MaxClients, MaxFindings, MaxPending, MaxSamples int
}

// DefaultOptions are the limits ntpd itself uses where it has them.
func DefaultOptions() Options {
	return Options{
		OffsetWarn: 128 * time.Millisecond, OffsetBad: time.Second,
		JitterWarn: 20 * time.Millisecond, DelayWarn: 250 * time.Millisecond, DistanceWarn: 1500 * time.Millisecond,
		Falseticker: 100 * time.Millisecond, FastPoll: 8 * time.Second, MatchWindow: 10 * time.Second,
		SpoofCount: 3, AmplifyBytes: 20000, AmplifyFactor: 10,
		MaxServers: 1024, MaxClients: 8192, MaxFindings: 2048, MaxPending: 8192, MaxSamples: 256,
	}
}

// Check reports the first option that cannot work.
func (o Options) Check() error {
	switch {
	case o.OffsetWarn <= 0 || o.OffsetBad <= o.OffsetWarn:
		return errors.New("offset limits must be positive and the bad one above the warning")
	case o.JitterWarn <= 0 || o.DelayWarn <= 0 || o.DistanceWarn <= 0 || o.Falseticker <= 0:
		return errors.New("jitter, delay, distance and falseticker limits must be positive")
	case o.FastPoll <= 0 || o.MatchWindow <= 0:
		return errors.New("fast poll and match window must be positive")
	case o.SpoofCount < 1 || o.AmplifyBytes < 1 || o.AmplifyFactor < 2:
		return errors.New("spoof count and amplification limits are too small")
	case o.MaxServers < 1 || o.MaxClients < 1 || o.MaxFindings < 1 || o.MaxPending < 1 || o.MaxSamples < 8:
		return errors.New("maximums must be positive, and at least 8 samples")
	}
	return nil
}

// limit picks the policy's value when it has one.
func limit(def, pol time.Duration) time.Duration {
	if pol > 0 {
		return pol
	}
	return def
}

// Finding is one problem, on a server, a client or the network.
type Finding struct {
	Code    string    `json:"code"`
	Level   string    `json:"level"`
	Title   string    `json:"title"`
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	Label   string    `json:"label"`
	Detail  string    `json:"detail"`
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// sample is one matched exchange.
type sample struct {
	at time.Time
	// offset is the client's clock minus the server's; cap is the
	// server's clock minus the capture's.
	offset, cap, delay time.Duration
}

type pairKey struct{ client, server netip.Addr }

type pair struct {
	pairKey
	requests, replies int
	samples           []sample
	lastReq           time.Time
	gaps              []time.Duration
	auth              string
	symmetric         bool
	bogus             int
}

type pendKey struct {
	from, to netip.Addr
	xmit     ntp.Time
}

type ctlKey struct{ server, peer netip.Addr }

type ctlCount struct {
	requests, responses int
	reqBytes, respBytes int
	ops                 map[string]int
}

// Server is a host that answered with time, or control queries.
type Server struct {
	Addr   netip.Addr `json:"addr"`
	Name   string     `json:"name,omitempty"`
	Policy string     `json:"policy,omitempty"`
	First  time.Time  `json:"first"`
	Last   time.Time  `json:"last"`
	// Replies counts time replies, Control the control and private-mode
	// responses.
	Replies int `json:"replies"`
	Control int `json:"control"`
	Clients int `json:"clients"`
	// From the latest reply.
	Stratum      int            `json:"stratum"`
	Leap         uint8          `json:"leap"`
	Version      uint8          `json:"version"`
	Poll         int8           `json:"poll"`
	Precision    int8           `json:"precision"`
	RefID        string         `json:"refid"`
	Upstream     string         `json:"upstream,omitempty"`
	RootDelay    time.Duration  `json:"rootDelay"`
	RootDisp     time.Duration  `json:"rootDisp"`
	RootDistance time.Duration  `json:"rootDistance"`
	RefAge       time.Duration  `json:"refAge"`
	Auth         string         `json:"auth"`
	Modes        []string       `json:"modes"`
	Kisses       map[string]int `json:"kisses"`
	Unsynced     int            `json:"unsynced"`
	// Against the consensus of all servers.
	HasOffset bool          `json:"hasOffset"`
	Offset    time.Duration `json:"offset"`
	Jitter    time.Duration `json:"jitter"`
	Delay     time.Duration `json:"delay"`
	Samples   int           `json:"samples"`
	Points    []Point       `json:"points,omitempty"`
	Worst     string        `json:"worst,omitempty"`

	refID   [4]byte
	clients map[netip.Addr]bool
}

// Label is the policy name, or the address.
func (s Server) Label() string {
	if s.Name != "" {
		return s.Name
	}
	return s.Addr.String()
}

// Client is a host that asked for time.
type Client struct {
	Addr      netip.Addr    `json:"addr"`
	First     time.Time     `json:"first"`
	Last      time.Time     `json:"last"`
	Requests  int           `json:"requests"`
	Replies   int           `json:"replies"`
	Servers   []string      `json:"servers"`
	Version   uint8         `json:"version"`
	Mode      string        `json:"mode"`
	Stratum   int           `json:"stratum"`
	Poll      int8          `json:"poll"`
	RefID     string        `json:"refid"`
	Auth      string        `json:"auth"`
	HasOffset bool          `json:"hasOffset"`
	Offset    time.Duration `json:"offset"`
	Jitter    time.Duration `json:"jitter"`
	Delay     time.Duration `json:"delay"`
	Points    []Point       `json:"points,omitempty"`
	Worst     string        `json:"worst,omitempty"`

	refID [4]byte
}

// Point is one offset on a trace.
type Point struct {
	At     time.Time     `json:"at"`
	Offset time.Duration `json:"offset"`
}

// Summary describes the capture as a whole.
type Summary struct {
	Start    time.Time      `json:"start"`
	End      time.Time      `json:"end"`
	Seconds  float64        `json:"seconds"`
	Messages int            `json:"messages"`
	Modes    map[string]int `json:"modes"`
	Matched  int            `json:"matched"`
	Bogus    int            `json:"bogus"`
	Cut      int            `json:"cut"`
	Servers  int            `json:"servers"`
	Clients  int            `json:"clients"`
	// Consensus is the median offset of the servers from the capture's
	// clock; the capture host is off by its negative.
	HasConsensus bool           `json:"hasConsensus"`
	Consensus    time.Duration  `json:"consensus"`
	Findings     map[string]int `json:"findings"`

	DroppedServers  int `json:"droppedServers,omitempty"`
	DroppedClients  int `json:"droppedClients,omitempty"`
	DroppedFindings int `json:"droppedFindings,omitempty"`
	DroppedPending  int `json:"droppedPending,omitempty"`
}

// Auditor collects a capture's NTP traffic. It is not safe for concurrent
// use; capture.Capture guards it.
type Auditor struct {
	opts    Options
	sum     Summary
	servers map[netip.Addr]*Server
	clients map[netip.Addr]*Client
	pairs   map[pairKey]*pair
	pending map[pendKey]time.Time
	ctl     map[ctlKey]*ctlCount
	events  map[string]*Finding
	notes   map[string][]string
	order   []string
	version int
	cache   []Finding
	cacheAt int
}

// New makes an auditor.
func New(o Options) *Auditor {
	return &Auditor{
		opts: o, sum: Summary{Modes: map[string]int{}}, servers: map[netip.Addr]*Server{}, clients: map[netip.Addr]*Client{},
		pairs: map[pairKey]*pair{}, pending: map[pendKey]time.Time{}, ctl: map[ctlKey]*ctlCount{}, events: map[string]*Finding{}, notes: map[string][]string{}, cacheAt: -1,
	}
}

// Options returns the options the auditor was made with.
func (a *Auditor) Options() Options { return a.opts }

// Add takes one UDP datagram to or from port 123.
func (a *Auditor) Add(p packet.Packet, ts time.Time) {
	if p.SrcPort != ntp.Port && p.DstPort != ntp.Port {
		return
	}
	a.version++
	s := &a.sum
	s.Messages++
	if s.Start.IsZero() || ts.Before(s.Start) {
		s.Start = ts
	}
	if ts.After(s.End) {
		s.End = ts
	}
	b := p.Payload
	version, mode, ok := ntp.ModeOf(b)
	if !ok {
		a.malformed(p, ts, "an empty datagram")
		return
	}
	s.Modes[ntp.ModeName(mode)]++
	switch {
	case mode == ntp.ModeReserved:
		a.malformed(p, ts, "mode 0")
		return
	case version == 0 || version > 4:
		a.malformed(p, ts, fmt.Sprintf("version %d", version))
		return
	case mode == ntp.ModeControl:
		a.control(p, ts)
		return
	case mode == ntp.ModePrivate:
		a.private(p, ts)
		return
	}
	if p.Cut() {
		// What follows the header was not kept; read the header alone.
		if len(b) < 48 {
			s.Cut++
			return
		}
		b = b[:48]
	}
	m, err := ntp.Parse(b)
	if err != nil {
		a.malformed(p, ts, reason("", err))
		return
	}
	if m.Version < 3 {
		kind, subject := KindClient, p.Src.String()
		if m.Mode == ntp.ModeServer || m.Mode == ntp.ModeBroadcast {
			kind = KindServer
		}
		a.raise("old-version", kind, subject, subject, fmt.Sprintf("sends NTP version %d in %s mode", m.Version, ntp.ModeName(m.Mode)), ts, 1)
	}
	switch m.Mode {
	case ntp.ModeClient:
		a.request(p, m, ts)
	case ntp.ModeServer:
		a.reply(p, m, ts)
	case ntp.ModeSymActive, ntp.ModeSymPassive:
		// Each side of a symmetric association asks and answers at once.
		a.reply(p, m, ts)
		a.request(p, m, ts)
	case ntp.ModeBroadcast:
		a.broadcast(p, m, ts)
	}
}

func (a *Auditor) client(addr netip.Addr, ts time.Time) *Client {
	if c := a.clients[addr]; c != nil {
		return c
	}
	if len(a.clients) >= a.opts.MaxClients {
		a.sum.DroppedClients++
		return nil
	}
	c := &Client{Addr: addr, First: ts, Servers: []string{}}
	a.clients[addr] = c
	return c
}

func (a *Auditor) server(addr netip.Addr, ts time.Time) *Server {
	if s := a.servers[addr]; s != nil {
		return s
	}
	if len(a.servers) >= a.opts.MaxServers {
		a.sum.DroppedServers++
		return nil
	}
	s := &Server{Addr: addr, First: ts, Modes: []string{}, Kisses: map[string]int{}, clients: map[netip.Addr]bool{}}
	if p := a.opts.Policy; p != nil {
		if ps, ok := p.Server(addr); ok {
			s.Name = ps.Name
		}
	}
	a.servers[addr] = s
	return s
}

func (a *Auditor) pair(client, server netip.Addr) *pair {
	k := pairKey{client, server}
	if pr := a.pairs[k]; pr != nil {
		return pr
	}
	// Pairs are bounded by the clients and servers they join; a pair of
	// strangers, such as a forger and its target, by the pending limit.
	if a.clients[client] == nil && a.servers[server] == nil && len(a.pairs) >= a.opts.MaxPending {
		return nil
	}
	pr := &pair{pairKey: k, auth: "nts"}
	a.pairs[k] = pr
	return pr
}

// weaker keeps the weaker of two authentications.
func weaker(have, got string) string {
	if have == "" || policy.AuthRank(got) < policy.AuthRank(have) {
		return got
	}
	return have
}

func addMode(modes []string, m string) []string {
	if !slices.Contains(modes, m) {
		modes = append(modes, m)
	}
	return modes
}

func (a *Auditor) request(p packet.Packet, m ntp.Message, ts time.Time) {
	c := a.client(p.Src, ts)
	if c == nil {
		return
	}
	c.Last = ts
	c.Requests++
	c.Version, c.Poll, c.Stratum = m.Version, m.Poll, int(m.Stratum)
	c.Mode = ntp.ModeName(m.Mode)
	c.refID = m.RefID
	if m.Stratum > 0 && m.Stratum < ntp.StratumUnsync {
		c.RefID = m.RefString()
	}
	c.Auth = weaker(c.Auth, m.Auth())
	if !slices.Contains(c.Servers, p.Dst.String()) && len(c.Servers) < 32 {
		c.Servers = append(c.Servers, p.Dst.String())
	}
	pr := a.pair(p.Src, p.Dst)
	if pr == nil {
		return
	}
	pr.requests++
	pr.auth = weaker(pr.auth, m.Auth())
	pr.symmetric = pr.symmetric || m.Mode != ntp.ModeClient
	if !pr.lastReq.IsZero() {
		pr.gaps = append(pr.gaps, ts.Sub(pr.lastReq))
		if len(pr.gaps) > 64 {
			pr.gaps = pr.gaps[1:]
		}
	}
	pr.lastReq = ts
	if m.Xmit.IsZero() {
		return
	}
	if len(a.pending) >= a.opts.MaxPending {
		a.expire(ts)
		if len(a.pending) >= a.opts.MaxPending {
			a.sum.DroppedPending++
			return
		}
	}
	a.pending[pendKey{p.Src, p.Dst, m.Xmit}] = ts
}

// expire forgets requests whose replies can no longer come.
func (a *Auditor) expire(ts time.Time) {
	for k, at := range a.pending {
		if ts.Sub(at) > a.opts.MatchWindow {
			delete(a.pending, k)
		}
	}
}

func (a *Auditor) reply(p packet.Packet, m ntp.Message, ts time.Time) {
	window := a.opts.MatchWindow
	if m.Mode != ntp.ModeServer {
		// Symmetric peers answer at their own poll interval.
		window = max(window, 2*ntp.PollInterval(m.Poll))
	}
	key := pendKey{p.Dst, p.Src, m.Orig}
	at, ok := a.pending[key]
	if !ok || ts.Sub(at) > window || ts.Before(at) {
		a.unmatched(p, m, ts)
		return
	}
	// Only a reply that answers a request describes its server: anyone
	// can send the others.
	delete(a.pending, key)
	s := a.server(p.Src, ts)
	if s == nil {
		return
	}
	a.sum.Matched++
	s.Last = ts
	s.Replies++
	if m.Mode == ntp.ModeServer {
		s.Modes = addMode(s.Modes, "server")
		if len(s.clients) < 4096 {
			s.clients[p.Dst] = true
		}
	} else {
		s.Modes = addMode(s.Modes, "symmetric")
	}
	kiss := m.Kiss()
	if kiss == "" {
		a.describe(s, m)
	} else {
		s.Kisses[kiss]++
		a.kiss(p, s, kiss, ts)
	}
	unsynced := m.Leap == ntp.LeapUnsync || m.Stratum == ntp.StratumUnsync
	if unsynced && kiss == "" {
		s.Unsynced++
	}
	if c := a.clients[p.Dst]; c != nil {
		c.Replies++
	}
	pr := a.pair(p.Dst, p.Src)
	if pr == nil {
		return
	}
	pr.replies++
	pr.auth = weaker(pr.auth, m.Auth())
	if kiss != "" || unsynced || m.Stratum == 0 {
		return
	}
	a.addSample(pr, m, at, ts)
}

// unmatched handles a reply that answers no request seen.
func (a *Auditor) unmatched(p packet.Packet, m ntp.Message, ts time.Time) {
	if m.Mode != ntp.ModeServer && m.Orig.IsZero() {
		// The first message of a symmetric association answers nothing.
		return
	}
	pr := a.pairs[pairKey{p.Dst, p.Src}]
	if pr == nil && ts.Sub(a.sum.Start) < a.opts.MatchWindow {
		// The request may have been sent before the capture began.
		return
	}
	a.sum.Bogus++
	if pr == nil {
		if pr = a.pair(p.Dst, p.Src); pr == nil {
			return
		}
	}
	how := "with an origin timestamp that matches no request it sent"
	if pr.requests == 0 {
		how = "although it never asked " + p.Src.String()
	}
	pr.bogus++
	if pr.bogus >= a.opts.SpoofCount {
		dst := p.Dst.String()
		a.raise("spoofed-reply", KindClient, dst, dst,
			fmt.Sprintf("%s from %s reached it %s", plural(pr.bogus, "reply", "replies"), p.Src, how), ts, a.more("spoofed-reply", dst, pr.bogus))
	}
}

// more is how much a raise adds: the whole count the first time, then one
// for each further event.
func (a *Auditor) more(code, subject string, total int) int {
	if a.events[code+"|"+subject] != nil {
		return 1
	}
	return total
}

func (a *Auditor) addSample(pr *pair, m ntp.Message, at, ts time.Time) {
	rtt := ts.Sub(at)
	proc := m.Xmit.Sub(m.Recv)
	t4 := m.Orig.Add(rtt)
	theta := (m.Recv.Sub(m.Orig) + m.Xmit.Sub(t4)) / 2
	capOff := (m.Recv.Sub(ntp.TimeOf(at)) + m.Xmit.Sub(ntp.TimeOf(ts))) / 2
	sm := sample{at: ts, offset: -theta, cap: capOff, delay: max(0, rtt-proc)}
	if len(pr.samples) >= a.opts.MaxSamples {
		copy(pr.samples, pr.samples[1:])
		pr.samples = pr.samples[:len(pr.samples)-1]
	}
	pr.samples = append(pr.samples, sm)
}

// describe takes what a server says about itself from a reply.
func (a *Auditor) describe(s *Server, m ntp.Message) {
	s.Stratum, s.Leap, s.Version = int(m.Stratum), m.Leap, m.Version
	s.Poll, s.Precision = m.Poll, m.Precision
	s.refID = m.RefID
	s.RefID = m.RefString()
	s.RootDelay, s.RootDisp, s.RootDistance = m.RootDelay.Duration(), m.RootDisp.Duration(), m.RootDistance()
	s.RefAge = 0
	if !m.Ref.IsZero() && !m.Xmit.IsZero() {
		s.RefAge = m.Xmit.Sub(m.Ref)
	}
	s.Auth = weaker(s.Auth, m.Auth())
}

func (a *Auditor) kiss(p packet.Packet, s *Server, code string, ts time.Time) {
	dst := p.Dst.String()
	switch code {
	case "DENY", "RSTR":
		a.raise("kiss-deny", KindClient, dst, dst, fmt.Sprintf("%s refused it with %s", s.Label(), code), ts, 1)
	case "RATE":
		a.raise("kiss-rate", KindClient, dst, dst, fmt.Sprintf("%s told it to poll less often", s.Label()), ts, 1)
	default:
		a.raise("kiss", KindClient, dst, dst, fmt.Sprintf("%s sent the code %s", s.Label(), code), ts, 1)
	}
}

func (a *Auditor) broadcast(p packet.Packet, m ntp.Message, ts time.Time) {
	s := a.server(p.Src, ts)
	if s == nil {
		return
	}
	s.Last = ts
	s.Modes = addMode(s.Modes, "broadcast")
	a.describe(s, m)
	auth := "without authentication"
	if m.Auth() != "none" {
		auth = "with " + m.Auth() + " authentication"
	}
	a.raise("broadcast", KindServer, s.Addr.String(), s.Label(), fmt.Sprintf("broadcasts time to %s %s", p.Dst, auth), ts, 1)
}

func (a *Auditor) ctlCount(server, peer netip.Addr) *ctlCount {
	k := ctlKey{server, peer}
	if c := a.ctl[k]; c != nil {
		return c
	}
	if len(a.ctl) >= a.opts.MaxClients {
		return nil
	}
	c := &ctlCount{ops: map[string]int{}}
	a.ctl[k] = c
	return c
}

// queried notes a control or private-mode request or response and raises
// what an answer reveals.
func (a *Auditor) queried(p packet.Packet, response bool, op string, ts time.Time) *Server {
	if !response {
		if c := a.ctlCount(p.Dst, p.Src); c != nil {
			c.requests++
			c.reqBytes += p.Len
			c.ops[op]++
		}
		return nil
	}
	s := a.server(p.Src, ts)
	if s == nil {
		return nil
	}
	s.Last = ts
	s.Control++
	if c := a.ctlCount(p.Src, p.Dst); c != nil {
		c.responses++
		c.respBytes += p.Len
	}
	if pol := a.opts.Policy; pol == nil || !pol.ControlAllowed(p.Dst) {
		subj := s.Addr.String()
		a.raise("control-query", KindServer, subj, s.Label(), "answered "+a.note("control-query", subj, op+" from "+p.Dst.String()), ts, 1)
	}
	return s
}

func (a *Auditor) control(p packet.Packet, ts time.Time) {
	c, err := ntp.ParseControl(p.Payload)
	if err != nil {
		a.malformed(p, ts, reason("control ", err))
		return
	}
	a.queried(p, c.Response, ntp.OpName(c.Opcode), ts)
}

func (a *Auditor) private(p packet.Packet, ts time.Time) {
	pm, err := ntp.ParsePrivate(p.Payload)
	if err != nil {
		a.malformed(p, ts, reason("private-mode ", err))
		return
	}
	s := a.queried(p, pm.Response, ntp.RequestName(pm.Request), ts)
	if s != nil && pm.Monlist() {
		a.raise("monlist", KindServer, s.Addr.String(), s.Label(), fmt.Sprintf("answered monlist to %s", p.Dst), ts, 1)
	}
}

// reason says what was wrong with a message in a few words.
func reason(kind string, err error) string {
	if errors.Is(err, ntp.ErrExtension) {
		return "a " + kind + "message whose extension fields do not add up"
	}
	return "a " + kind + "message too short to read"
}

func (a *Auditor) malformed(p packet.Packet, ts time.Time, why string) {
	kind := KindClient
	if p.SrcPort == ntp.Port && p.DstPort != ntp.Port {
		kind = KindServer
	}
	src := p.Src.String()
	a.raise("malformed", kind, src, src, "sent "+a.note("malformed", src, why), ts, 1)
}

// note adds a distinct item to the detail of a finding and returns the
// detail: the first few items, then how many more.
func (a *Auditor) note(code, subject, item string) string {
	k := code + "|" + subject
	items := a.notes[k]
	if !slices.Contains(items, item) && len(items) < 32 {
		items = append(items, item)
		a.notes[k] = items
	}
	const show = 3
	if len(items) <= show {
		return strings.Join(items, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(items[:show], "; "), len(items)-show)
}

// raise records an event finding, or adds n to the one already raised
// with the same code and subject.
func (a *Auditor) raise(code, kind, subject, label, detail string, ts time.Time, n int) {
	k := code + "|" + subject
	if f := a.events[k]; f != nil {
		f.Count += n
		f.Last = ts
		f.Detail = detail
		return
	}
	if len(a.events) >= a.opts.MaxFindings {
		a.sum.DroppedFindings++
		return
	}
	c := CheckFor(code)
	a.events[k] = &Finding{Code: code, Level: c.Level, Title: c.Title, Kind: kind, Subject: subject, Label: label, Detail: detail, Count: n, First: ts, Last: ts}
	a.order = append(a.order, k)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
