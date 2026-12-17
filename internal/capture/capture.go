// Package capture ties the pieces together: it reads a capture file or a
// live feed of frames, decodes the NTP datagrams, feeds the auditor and
// answers questions about the result. A Capture is safe for concurrent use; a Set
// holds several and tells listeners when any of them changes.
package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/betulaydurmuss/tickwise/internal/clock"
	"github.com/betulaydurmuss/tickwise/internal/ntp"
	"github.com/betulaydurmuss/tickwise/internal/packet"
	"github.com/betulaydurmuss/tickwise/internal/pcap"
	"github.com/betulaydurmuss/tickwise/internal/policy"
)

// Info describes a capture.
type Info struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Source  string `json:"source"`
	Format  string `json:"format"`
	Link    string `json:"link"`
	Live    bool   `json:"live"`
	Error   string `json:"error,omitempty"`
	Version uint64 `json:"version"`
	Frames  int    `json:"frames"`
	// Skipped counts frames that could not be decoded, by reason.
	Skipped map[string]int `json:"skipped"`
	Loaded  time.Time      `json:"loaded"`
}

// View is everything the overview needs.
type View struct {
	Info     Info            `json:"info"`
	Summary  clock.Summary   `json:"summary"`
	Servers  []clock.Server  `json:"servers"`
	Clients  []clock.Client  `json:"clients"`
	Findings []clock.Finding `json:"findings"`
	// Traces are the clients with their offsets over time.
	Traces []clock.Client `json:"traces"`
	Tree   clock.Tree     `json:"tree"`
}

// Capture is one source of frames and what was learned from it.
type Capture struct {
	mu      sync.Mutex
	info    Info
	aud     *clock.Auditor
	view    *View
	viewVer uint64
	changed func()
}

// New returns an empty capture audited with opt.
func New(id, name, source string, opt clock.Options) *Capture {
	return &Capture{
		info: Info{ID: id, Name: name, Source: source, Skipped: map[string]int{}, Loaded: time.Now().UTC()},
		aud:  clock.New(opt),
	}
}

// Add decodes and feeds one frame.
func (c *Capture) Add(p pcap.Packet) {
	c.mu.Lock()
	c.add(p)
	c.mu.Unlock()
	c.notify()
}

func (c *Capture) add(p pcap.Packet) {
	c.info.Version++
	c.info.Frames++
	if c.info.Link == "" {
		c.info.Link = p.Link.String()
	}
	d, err := packet.Decode(p.Link, p.Data)
	if err != nil {
		reason := "not-udp"
		switch {
		case errors.Is(err, packet.ErrLink):
			reason = "link-type"
		case errors.Is(err, packet.ErrShort):
			reason = "truncated"
		case errors.Is(err, packet.ErrFragment):
			reason = "fragment"
		}
		c.info.Skipped[reason]++
		return
	}
	if d.SrcPort != ntp.Port && d.DstPort != ntp.Port {
		c.info.Skipped["other-port"]++
		return
	}
	c.aud.Add(d, p.Time)
}

func (c *Capture) notify() {
	c.mu.Lock()
	fn := c.changed
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// SetLive marks whether frames are still arriving.
func (c *Capture) SetLive(live bool) {
	c.mu.Lock()
	c.info.Live = live
	c.info.Version++
	c.mu.Unlock()
	c.notify()
}

// SetError records why reading stopped.
func (c *Capture) SetError(err error) {
	c.mu.Lock()
	c.info.Error = err.Error()
	c.info.Version++
	c.mu.Unlock()
	c.notify()
}

// batch is how many frames ReadFrom feeds under one lock.
const batch = 256

// ReadFrom reads a whole capture from r. With a follow reader it keeps
// going until ctx is done. Frames already read stay in the capture when
// it fails part way.
func (c *Capture) ReadFrom(ctx context.Context, r io.Reader) error {
	pr, err := pcap.NewReader(r)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.info.Format = string(pr.Format())
	c.mu.Unlock()
	for {
		c.mu.Lock()
		var rerr error
		for range batch {
			p, err := pr.Next()
			if err != nil {
				rerr = err
				break
			}
			c.add(p)
		}
		c.mu.Unlock()
		c.notify()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
		if err := ctx.Err(); err != nil {
			return nil
		}
	}
}

// Info returns the capture's description.
func (c *Capture) Info() Info {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.infoLocked()
}

func (c *Capture) infoLocked() Info {
	in := c.info
	in.Skipped = make(map[string]int, len(c.info.Skipped))
	for k, v := range c.info.Skipped {
		in.Skipped[k] = v
	}
	return in
}

// View returns the overview of the capture. It is computed again only
// when frames arrived since the last call.
func (c *Capture) View() View {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.view != nil && c.viewVer == c.info.Version {
		return *c.view
	}
	v := &View{
		Info: c.infoLocked(), Summary: c.aud.Summary(), Servers: c.aud.Servers(), Clients: c.aud.Clients(),
		Findings: c.aud.Findings(), Traces: c.aud.Traces(), Tree: c.aud.Tree(),
	}
	c.view, c.viewVer = v, c.info.Version
	return *v
}

// Server returns one server with its trace and the pairs it is in.
func (c *Capture) Server(addr netip.Addr) (clock.Server, []clock.Pair, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.aud.Server(addr)
	if !ok {
		return s, nil, false
	}
	return s, c.aud.Pairs(addr), true
}

// Client returns one client with its trace and the pairs it is in.
func (c *Capture) Client(addr netip.Addr) (clock.Client, []clock.Pair, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cl, ok := c.aud.Client(addr)
	if !ok {
		return cl, nil, false
	}
	return cl, c.aud.Pairs(addr), true
}

// Learn drafts a policy from the capture.
func (c *Capture) Learn() clock.Draft {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.aud.Learn()
}

// Set is the captures a server knows about.
type Set struct {
	opt   clock.Options
	mu    sync.Mutex
	list  []*Capture
	subs  map[chan struct{}]struct{}
	newID int
}

// NewSet returns an empty set whose captures are audited with opt.
func NewSet(opt clock.Options) *Set {
	return &Set{opt: opt, subs: map[chan struct{}]struct{}{}}
}

// Policy returns the policy captures are checked against, or nil.
func (s *Set) Policy() *policy.Policy { return s.opt.Policy }

// Add creates a capture in the set.
func (s *Set) Add(name, source string) *Capture {
	s.mu.Lock()
	s.newID++
	c := New(fmt.Sprint(s.newID), name, source, s.opt)
	c.changed = s.broadcast
	s.list = append(s.list, c)
	s.mu.Unlock()
	s.broadcast()
	return c
}

// Get returns the capture with the given id.
func (s *Set) Get(id string) *Capture {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.list {
		if c.info.ID == id {
			return c
		}
	}
	return nil
}

// Infos describes every capture, oldest first.
func (s *Set) Infos() []Info {
	s.mu.Lock()
	list := append([]*Capture(nil), s.list...)
	s.mu.Unlock()
	out := make([]Info, 0, len(list))
	for _, c := range list {
		out = append(out, c.Info())
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Loaded.Before(out[j].Loaded) })
	return out
}

// Subscribe returns a channel that receives a value, coalesced, whenever
// a capture changes, and a function to stop.
func (s *Set) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}
}

func (s *Set) broadcast() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
