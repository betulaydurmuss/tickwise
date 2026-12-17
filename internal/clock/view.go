package clock

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/betulaydurmuss/tickwise/internal/ntp"
	"github.com/betulaydurmuss/tickwise/internal/policy"
)

// recent is how many of the latest samples of a pair make its offset.
const recent = 8

// maxPoints bounds a trace.
const maxPoints = 240

func median(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	s := slices.Clone(ds)
	slices.Sort(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// jitter is the root mean square of the differences between successive
// offsets, as RFC 5905 defines it.
func jitter(ss []sample) time.Duration {
	if len(ss) < 2 {
		return 0
	}
	var sum float64
	for i := 1; i < len(ss); i++ {
		d := float64(ss[i].offset - ss[i-1].offset)
		sum += d * d
	}
	return time.Duration(math.Sqrt(sum / float64(len(ss)-1)))
}

func last(ss []sample, n int) []sample {
	return ss[max(0, len(ss)-n):]
}

// state is what the views and the derived findings share: the consensus
// and each server's distance from it.
type state struct {
	ok        bool
	consensus time.Duration
	serverOff map[netip.Addr]time.Duration
	serverCap map[netip.Addr][]time.Duration
}

func (a *Auditor) state() state {
	st := state{serverOff: map[netip.Addr]time.Duration{}, serverCap: map[netip.Addr][]time.Duration{}}
	for _, pr := range a.pairs {
		for _, sm := range pr.samples {
			st.serverCap[pr.server] = append(st.serverCap[pr.server], sm.cap)
		}
	}
	var meds []time.Duration
	for addr, caps := range st.serverCap {
		m := median(caps)
		st.serverOff[addr] = m
		meds = append(meds, m)
	}
	if len(meds) == 0 {
		return st
	}
	st.ok = true
	st.consensus = median(meds)
	for addr := range st.serverOff {
		st.serverOff[addr] -= st.consensus
	}
	return st
}

// pairOffset is a client's offset from the consensus, measured through one
// server: its offset from the server plus the server's from the consensus.
func (st state) pairOffset(pr *pair) (time.Duration, bool) {
	if !st.ok || len(pr.samples) == 0 {
		return 0, false
	}
	var ds []time.Duration
	for _, sm := range last(pr.samples, recent) {
		ds = append(ds, sm.offset)
	}
	return median(ds) + st.serverOff[pr.server], true
}

func points(ps []Point) []Point {
	slices.SortFunc(ps, func(x, y Point) int { return x.At.Compare(y.At) })
	if len(ps) <= maxPoints {
		return ps
	}
	out := make([]Point, 0, maxPoints)
	step := float64(len(ps)) / maxPoints
	for i := range maxPoints {
		out = append(out, ps[int(float64(i)*step)])
	}
	return out
}

func (a *Auditor) pairsOf(addr netip.Addr, asClient bool) []*pair {
	var out []*pair
	for _, pr := range a.pairs {
		if (asClient && pr.client == addr) || (!asClient && pr.server == addr) {
			out = append(out, pr)
		}
	}
	slices.SortFunc(out, func(x, y *pair) int {
		return cmp.Or(x.client.Compare(y.client), x.server.Compare(y.server))
	})
	return out
}

func (a *Auditor) snapServer(s *Server, st state, worst map[string]string, withPoints bool) Server {
	v := *s
	v.Modes = slices.Clone(s.Modes)
	v.Kisses = make(map[string]int, len(s.Kisses))
	for k, n := range s.Kisses {
		v.Kisses[k] = n
	}
	v.Clients = len(s.clients)
	v.Policy = a.policyState(s)
	v.Upstream = a.upstream(s)
	if up, err := netip.ParseAddr(v.Upstream); err == nil && up.Is6() {
		// The reference ID of an IPv6 upstream is a hash of its address.
		v.RefID = v.Upstream + " (hash)"
	}
	if off, ok := st.serverOff[s.Addr]; ok {
		v.HasOffset, v.Offset = true, off
	}
	var jits, dels []time.Duration
	var pts []Point
	for _, pr := range a.pairsOf(s.Addr, false) {
		v.Samples += len(pr.samples)
		if len(pr.samples) >= 2 {
			// Jitter of the server as the capture sees it.
			cs := make([]sample, len(pr.samples))
			for i, sm := range pr.samples {
				cs[i] = sample{offset: sm.cap}
			}
			jits = append(jits, jitter(cs))
		}
		for _, sm := range pr.samples {
			dels = append(dels, sm.delay)
			if withPoints {
				pts = append(pts, Point{At: sm.at, Offset: sm.cap - st.consensus})
			}
		}
	}
	v.Jitter, v.Delay = median(jits), median(dels)
	if withPoints {
		v.Points = points(pts)
	}
	v.Worst = worst[s.Addr.String()]
	v.clients = nil
	return v
}

func (a *Auditor) snapClient(c *Client, st state, worst map[string]string, withPoints bool) Client {
	v := *c
	v.Servers = slices.Clone(c.Servers)
	var offs, jits, dels []time.Duration
	var pts []Point
	for _, pr := range a.pairsOf(c.Addr, true) {
		if off, ok := st.pairOffset(pr); ok {
			offs = append(offs, off)
		}
		if len(pr.samples) >= 2 {
			jits = append(jits, jitter(pr.samples))
		}
		for _, sm := range pr.samples {
			dels = append(dels, sm.delay)
			if withPoints && st.ok {
				pts = append(pts, Point{At: sm.at, Offset: sm.offset + st.serverOff[pr.server]})
			}
		}
	}
	if len(offs) > 0 {
		v.HasOffset, v.Offset = true, median(offs)
	}
	v.Jitter, v.Delay = median(jits), median(dels)
	if withPoints {
		v.Points = points(pts)
	}
	v.Worst = worst[c.Addr.String()]
	return v
}

// policyState says how the policy sees a server that served time: listed,
// unlisted, or "" without a policy.
func (a *Auditor) policyState(s *Server) string {
	p := a.opts.Policy
	if p == nil || len(p.Servers) == 0 || s.Replies == 0 {
		return ""
	}
	if _, ok := p.Server(s.Addr); ok {
		return "listed"
	}
	return "unlisted"
}

// hostByRef finds a known host whose address is a reference ID.
func (a *Auditor) hostByRef(ref [4]byte) (netip.Addr, bool) {
	var found []netip.Addr
	for addr := range a.servers {
		if ntp.RefIDOf(addr) == ref {
			found = append(found, addr)
		}
	}
	for addr := range a.clients {
		if ntp.RefIDOf(addr) == ref && a.servers[addr] == nil {
			found = append(found, addr)
		}
	}
	if len(found) == 0 {
		return netip.Addr{}, false
	}
	slices.SortFunc(found, netip.Addr.Compare)
	return found[0], true
}

// upstream is the address of the known host a server takes its time from.
func (a *Auditor) upstream(s *Server) string {
	if s.Stratum < 2 || s.Stratum >= int(ntp.StratumUnsync) {
		return ""
	}
	if addr, ok := a.hostByRef(s.refID); ok && addr != s.Addr {
		return addr.String()
	}
	return ""
}

func (a *Auditor) worst() map[string]string {
	w := map[string]string{}
	for _, f := range a.Findings() {
		if Rank(f.Level) > Rank(w[f.Subject]) {
			w[f.Subject] = f.Level
		}
	}
	return w
}

// Servers lists the servers, lowest stratum first.
func (a *Auditor) Servers() []Server {
	st, w := a.state(), a.worst()
	out := make([]Server, 0, len(a.servers))
	for _, s := range a.servers {
		out = append(out, a.snapServer(s, st, w, false))
	}
	slices.SortFunc(out, func(x, y Server) int {
		return cmp.Or(cmp.Compare(stratumOrder(x.Stratum), stratumOrder(y.Stratum)), x.Addr.Compare(y.Addr))
	})
	return out
}

// stratumOrder puts unsynchronised and unknown strata last.
func stratumOrder(s int) int {
	if s == 0 || s >= int(ntp.StratumUnsync) {
		return 100
	}
	return s
}

// Server returns one server with its trace.
func (a *Auditor) Server(addr netip.Addr) (Server, bool) {
	s := a.servers[addr.Unmap()]
	if s == nil {
		return Server{}, false
	}
	return a.snapServer(s, a.state(), a.worst(), true), true
}

// Clients lists the clients, furthest from the consensus first.
func (a *Auditor) Clients() []Client {
	st, w := a.state(), a.worst()
	out := make([]Client, 0, len(a.clients))
	for _, c := range a.clients {
		out = append(out, a.snapClient(c, st, w, false))
	}
	slices.SortFunc(out, func(x, y Client) int {
		return cmp.Or(cmp.Compare(absDur(y.Offset), absDur(x.Offset)), x.Addr.Compare(y.Addr))
	})
	return out
}

// Client returns one client with its trace.
func (a *Auditor) Client(addr netip.Addr) (Client, bool) {
	c := a.clients[addr.Unmap()]
	if c == nil {
		return Client{}, false
	}
	return a.snapClient(c, a.state(), a.worst(), true), true
}

// Traces returns the trace of every client, for the overview.
func (a *Auditor) Traces() []Client {
	st, w := a.state(), a.worst()
	out := make([]Client, 0, len(a.clients))
	for _, c := range a.clients {
		v := a.snapClient(c, st, w, true)
		if len(v.Points) > 0 {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(x, y Client) int { return x.Addr.Compare(y.Addr) })
	return out
}

// Pair is one client and server as a pair.
type Pair struct {
	Client    string        `json:"client"`
	Server    string        `json:"server"`
	Requests  int           `json:"requests"`
	Replies   int           `json:"replies"`
	Samples   int           `json:"samples"`
	HasOffset bool          `json:"hasOffset"`
	Offset    time.Duration `json:"offset"`
	Jitter    time.Duration `json:"jitter"`
	Delay     time.Duration `json:"delay"`
	Poll      time.Duration `json:"poll"`
	Auth      string        `json:"auth"`
	Symmetric bool          `json:"symmetric"`
	Bogus     int           `json:"bogus"`
}

// Pairs lists the pairs a host is in, as client and as server.
func (a *Auditor) Pairs(addr netip.Addr) []Pair {
	addr = addr.Unmap()
	st := a.state()
	var out []Pair
	for _, pr := range append(a.pairsOf(addr, true), a.pairsOf(addr, false)...) {
		v := Pair{
			Client: pr.client.String(), Server: pr.server.String(), Requests: pr.requests, Replies: pr.replies,
			Samples: len(pr.samples), Jitter: jitter(pr.samples), Poll: median(pr.gaps), Auth: pr.auth, Symmetric: pr.symmetric, Bogus: pr.bogus,
		}
		if pr.requests == 0 {
			v.Auth = ""
		}
		v.Offset, v.HasOffset = st.pairOffset(pr)
		var dels []time.Duration
		for _, sm := range pr.samples {
			dels = append(dels, sm.delay)
		}
		v.Delay = median(dels)
		out = append(out, v)
	}
	return out
}

// Summary describes the capture.
func (a *Auditor) Summary() Summary {
	s := a.sum
	s.Modes = make(map[string]int, len(a.sum.Modes))
	for k, n := range a.sum.Modes {
		s.Modes[k] = n
	}
	s.Servers, s.Clients = len(a.servers), len(a.clients)
	if !s.Start.IsZero() {
		s.Seconds = s.End.Sub(s.Start).Seconds()
	}
	st := a.state()
	s.HasConsensus, s.Consensus = st.ok, st.consensus
	s.Findings = map[string]int{}
	for _, f := range a.Findings() {
		s.Findings[f.Level]++
	}
	return s
}

// Findings lists the findings, worst first, then earliest.
func (a *Auditor) Findings() []Finding {
	if a.cacheAt == a.version {
		return a.cache
	}
	out := make([]Finding, 0, len(a.order))
	for _, k := range a.order {
		out = append(out, *a.events[k])
	}
	out = append(out, a.derive()...)
	slices.SortStableFunc(out, func(x, y Finding) int {
		return cmp.Or(
			cmp.Compare(Rank(y.Level), Rank(x.Level)),
			x.First.Compare(y.First),
			cmp.Compare(x.Code, y.Code),
			cmp.Compare(x.Subject, y.Subject))
	})
	a.cache, a.cacheAt = out, a.version
	return out
}

// derive works out the findings that follow from the servers, clients and
// pairs as a whole rather than from single messages.
func (a *Auditor) derive() []Finding {
	var out []Finding
	st := a.state()
	o := a.opts
	pol := o.Policy
	if pol == nil {
		pol = &policy.Policy{}
	}
	add := func(code, kind, subject, label, detail string, n int, first, lastAt time.Time) {
		c := CheckFor(code)
		out = append(out, Finding{Code: code, Level: c.Level, Title: c.Title, Kind: kind, Subject: subject, Label: label, Detail: detail, Count: n, First: first, Last: lastAt})
	}

	for _, s := range a.servers {
		subj, label := s.Addr.String(), s.Label()
		if off, ok := st.serverOff[s.Addr]; ok && len(st.serverOff) >= 3 && absDur(off) > o.Falseticker {
			add("falseticker", KindServer, subj, label, fmt.Sprintf("is %s from the consensus of %d servers", signed(off), len(st.serverOff)), s.Replies, s.First, s.Last)
		}
		if s.Unsynced > 0 {
			add("unsynced-server", KindServer, subj, label, fmt.Sprintf("answered %s while unsynchronised", plural(s.Unsynced, "request", "requests")), s.Unsynced, s.First, s.Last)
		}
		if s.Leap == ntp.LeapAdd || s.Leap == ntp.LeapDelete {
			what := "an extra second"
			if s.Leap == ntp.LeapDelete {
				what = "a missing second"
			}
			add("leap-pending", KindServer, subj, label, "announces "+what+" at the end of the month", s.Replies, s.First, s.Last)
		}
		synced := s.Stratum >= 1 && s.Stratum < int(ntp.StratumUnsync) && s.Leap != ntp.LeapUnsync
		if synced && s.RootDistance > limit(o.DistanceWarn, pol.MaxDistance) {
			add("root-distance", KindServer, subj, label, fmt.Sprintf("root distance %s (delay %s, dispersion %s)", short(s.RootDistance), short(s.RootDelay), short(s.RootDisp)), s.Replies, s.First, s.Last)
		}
		if synced && s.RefAge > time.Hour {
			add("stale-reference", KindServer, subj, label, fmt.Sprintf("last set its clock %s before answering, at stratum %d", Dur(s.RefAge), s.Stratum), s.Replies, s.First, s.Last)
		}
		if len(pol.Servers) > 0 && len(s.clients) > 0 {
			ps, listed := pol.Server(s.Addr)
			switch {
			case !listed:
				add("unknown-server", KindServer, subj, label, fmt.Sprintf("served %s", plural(len(s.clients), "client", "clients")), s.Replies, s.First, s.Last)
			case ps.MaxStratum > 0 && s.Stratum > ps.MaxStratum && synced:
				add("policy-drift", KindServer, subj, label, fmt.Sprintf("announces stratum %d; the policy allows at most %d", s.Stratum, ps.MaxStratum), s.Replies, s.First, s.Last)
			}
		}
	}
	out = append(out, a.loops()...)

	type worstPair struct {
		pr  *pair
		val time.Duration
	}
	jit, del, fast, auth := map[netip.Addr]worstPair{}, map[netip.Addr]worstPair{}, map[netip.Addr]worstPair{}, map[netip.Addr]*pair{}
	symmetric := map[string]*pair{}
	for _, pr := range a.pairs {
		if j := jitter(pr.samples); len(pr.samples) >= 4 && j > limit(o.JitterWarn, pol.MaxJitter) && j > jit[pr.client].val {
			jit[pr.client] = worstPair{pr, j}
		}
		var dels []time.Duration
		for _, sm := range pr.samples {
			dels = append(dels, sm.delay)
		}
		if d := median(dels); d > limit(o.DelayWarn, pol.MaxDelay) && d > del[pr.client].val {
			del[pr.client] = worstPair{pr, d}
		}
		if g := median(pr.gaps); pr.requests >= 12 && !pr.symmetric && g < o.FastPoll && (fast[pr.client].pr == nil || g < fast[pr.client].val) {
			fast[pr.client] = worstPair{pr, g}
		}
		if _, listed := pol.Server(pr.server); pol.Auth != "" && listed && pr.requests > 0 && policy.AuthRank(pr.auth) < policy.AuthRank(pol.Auth) {
			auth[pr.client] = pr
		}
		if pr.symmetric && pr.requests > 0 {
			lo, hi := pr.client, pr.server
			if hi.Less(lo) {
				lo, hi = hi, lo
			}
			symmetric[lo.String()+" "+hi.String()] = pr
		}
	}
	label := func(addr netip.Addr) string {
		if s := a.servers[addr]; s != nil {
			return s.Label()
		}
		return addr.String()
	}
	for addr, w := range jit {
		c := a.clients[addr]
		add("jitter", KindClient, addr.String(), addr.String(), fmt.Sprintf("jitter %s to %s", short(w.val), label(w.pr.server)), len(w.pr.samples), c.First, c.Last)
	}
	for addr, w := range del {
		c := a.clients[addr]
		add("delay", KindClient, addr.String(), addr.String(), fmt.Sprintf("round trip %s to %s", short(w.val), label(w.pr.server)), len(w.pr.samples), c.First, c.Last)
	}
	for addr, w := range fast {
		c := a.clients[addr]
		add("fast-poll", KindClient, addr.String(), addr.String(), fmt.Sprintf("asks %s every %s", label(w.pr.server), short(w.val)), w.pr.requests, c.First, c.Last)
	}
	for addr, pr := range auth {
		c := a.clients[addr]
		add("no-auth", KindClient, addr.String(), addr.String(), fmt.Sprintf("exchanges time with %s with %s authentication; the policy requires %s", label(pr.server), authName(pr.auth), pol.Auth), pr.requests, c.First, c.Last)
	}
	for _, pr := range symmetric {
		lo, hi := pr.client, pr.server
		if hi.Less(lo) {
			lo, hi = hi, lo
		}
		first, lastAt := a.sum.Start, a.sum.End
		add("symmetric", KindServer, lo.String(), label(lo), fmt.Sprintf("peers with %s, %s", label(hi), authName(pr.auth)+" authentication"), pr.requests, first, lastAt)
	}
	for addr, c := range a.clients {
		off, ok := a.clientOffset(addr, st)
		if !ok {
			continue
		}
		switch {
		case absDur(off) > o.OffsetBad:
			add("clock-error", KindClient, addr.String(), addr.String(), fmt.Sprintf("is %s from the consensus", signed(off)), c.Replies, c.First, c.Last)
		case absDur(off) > limit(o.OffsetWarn, pol.MaxOffset):
			add("offset", KindClient, addr.String(), addr.String(), fmt.Sprintf("is %s from the consensus", signed(off)), c.Replies, c.First, c.Last)
		}
	}
	for k, c := range a.ctl {
		if c.respBytes >= o.AmplifyBytes && c.respBytes >= o.AmplifyFactor*max(1, c.reqBytes) {
			s := a.servers[k.server]
			if s == nil {
				continue
			}
			add("amplification", KindServer, k.server.String(), s.Label(),
				fmt.Sprintf("sent %d bytes to %s for %d bytes of requests (%d×)", c.respBytes, k.peer, c.reqBytes, c.respBytes/max(1, c.reqBytes)), c.responses, s.First, s.Last)
		}
	}
	return out
}

func (a *Auditor) clientOffset(addr netip.Addr, st state) (time.Duration, bool) {
	var offs []time.Duration
	for _, pr := range a.pairsOf(addr, true) {
		if off, ok := st.pairOffset(pr); ok {
			offs = append(offs, off)
		}
	}
	if len(offs) == 0 {
		return 0, false
	}
	return median(offs), true
}

// loops follows each server's reference ID to the server it names and
// reports every server on a cycle once.
func (a *Auditor) loops() []Finding {
	next := map[netip.Addr]netip.Addr{}
	for addr, s := range a.servers {
		if up := a.upstream(s); up != "" {
			next[addr] = netip.MustParseAddr(up)
		}
	}
	var out []Finding
	seen := map[netip.Addr]bool{}
	starts := make([]netip.Addr, 0, len(next))
	for addr := range next {
		starts = append(starts, addr)
	}
	slices.SortFunc(starts, netip.Addr.Compare)
	for _, start := range starts {
		path := []netip.Addr{start}
		at := start
		for range len(next) {
			n, ok := next[at]
			if !ok {
				break
			}
			if i := slices.Index(path, n); i >= 0 {
				cycle := path[i:]
				names := make([]string, 0, len(cycle)+1)
				for _, c := range cycle {
					names = append(names, a.servers[c].Label())
				}
				names = append(names, a.servers[cycle[0]].Label())
				for _, c := range cycle {
					if seen[c] {
						continue
					}
					seen[c] = true
					s := a.servers[c]
					ch := CheckFor("stratum-loop")
					out = append(out, Finding{Code: ch.Code, Level: ch.Level, Title: ch.Title, Kind: KindServer, Subject: c.String(), Label: s.Label(),
						Detail: strings.Join(names, " → "), Count: s.Replies, First: s.First, Last: s.Last})
				}
				break
			}
			path = append(path, n)
			at = n
		}
	}
	return out
}

func authName(a string) string {
	switch a {
	case "", "none", "crypto-nak":
		return "no"
	}
	return a
}

// signed shows an offset with its sign and a unit that suits it.
func signed(d time.Duration) string {
	s := short(absDur(d))
	if d < 0 {
		return "−" + s
	}
	return "+" + s
}

// short shows a duration in µs, ms or s with up to three digits.
func short(d time.Duration) string {
	switch a := absDur(d); {
	case a < time.Millisecond:
		return fmt.Sprintf("%dµs", d.Microseconds())
	case a < 10*time.Millisecond:
		return fmt.Sprintf("%.2fms", float64(d)/1e6)
	case a < time.Second:
		return fmt.Sprintf("%.0fms", float64(d)/1e6)
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}

// Short is exported for reports.
func Short(d time.Duration) string { return short(d) }

// Signed is exported for reports.
func Signed(d time.Duration) string { return signed(d) }

// Dur shows a longer span in whole units.
func Dur(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	case d >= 2*time.Minute:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	return fmt.Sprintf("%d s", int(d.Seconds()))
}
