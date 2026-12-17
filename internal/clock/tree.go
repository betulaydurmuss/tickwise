package clock

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/betulaydurmuss/tickwise/internal/ntp"
)

// Node kinds of the stratum tree.
const (
	NodeRefclock = "refclock"
	NodeExternal = "external"
	NodeServer   = "server"
	NodeClient   = "client"
)

// Node is one clock in the stratum tree.
type Node struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Kind    string `json:"kind"`
	Stratum int    `json:"stratum"`
	// Offset from the consensus, when known.
	HasOffset bool   `json:"hasOffset"`
	Offset    int64  `json:"offset"`
	Worst     string `json:"worst,omitempty"`
}

// Edge points from a clock to the one it takes time from. Sync edges
// follow reference IDs; poll edges are servers a client asks without
// naming them as its source.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// Tree is the stratum tree: reference clocks and upstream servers outside
// the capture at the top, then the servers and clients heard.
type Tree struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// Tree builds the stratum tree.
func (a *Auditor) Tree() Tree {
	st, w := a.state(), a.worst()
	t := Tree{Nodes: []Node{}, Edges: []Edge{}}
	have := map[string]bool{}
	node := func(n Node) {
		if !have[n.ID] {
			have[n.ID] = true
			t.Nodes = append(t.Nodes, n)
		}
	}
	for _, s := range a.servers {
		if s.Replies == 0 {
			continue
		}
		id := s.Addr.String()
		n := Node{ID: id, Label: s.Label(), Kind: NodeServer, Stratum: s.Stratum, Worst: w[id]}
		if off, ok := st.serverOff[s.Addr]; ok {
			n.HasOffset, n.Offset = true, int64(off)
		}
		node(n)
		switch {
		case s.Stratum == 1:
			ref := "clock:" + id
			node(Node{ID: ref, Label: s.RefID, Kind: NodeRefclock, Stratum: 0})
			t.Edges = append(t.Edges, Edge{From: id, To: ref, Kind: "sync"})
		case s.Stratum >= 2 && s.Stratum < int(ntp.StratumUnsync):
			if up := a.upstream(s); up != "" {
				t.Edges = append(t.Edges, Edge{From: id, To: up, Kind: "sync"})
			} else {
				ext := "ext:" + s.RefID
				node(Node{ID: ext, Label: s.RefID, Kind: NodeExternal, Stratum: s.Stratum - 1})
				t.Edges = append(t.Edges, Edge{From: id, To: ext, Kind: "sync"})
			}
		}
	}
	for _, c := range a.clients {
		id := c.Addr.String()
		if s := a.servers[c.Addr]; s != nil && s.Replies > 0 {
			// A server that also asks others: its sync edge comes from its
			// reference ID; its other servers are polls.
			for _, srv := range c.Servers {
				if srv != a.upstream(s) && a.servers[netip.MustParseAddr(srv)] != nil {
					t.Edges = append(t.Edges, Edge{From: id, To: srv, Kind: "poll"})
				}
			}
			continue
		}
		var asked []netip.Addr
		for _, srv := range c.Servers {
			addr := netip.MustParseAddr(srv)
			if s := a.servers[addr]; s != nil && s.Replies > 0 {
				asked = append(asked, addr)
			}
		}
		if len(asked) == 0 {
			continue
		}
		sync, named := netip.Addr{}, false
		if c.RefID != "" {
			if addr, ok := a.hostByRef(c.refID); ok && slices.Contains(asked, addr) {
				sync, named = addr, true
			}
		}
		stratum := c.Stratum
		if stratum == 0 || stratum >= int(ntp.StratumUnsync) {
			stratum = 16
			for _, addr := range asked {
				if s := a.servers[addr]; s.Stratum > 0 && s.Stratum < int(ntp.StratumUnsync) {
					stratum = min(stratum, s.Stratum+1)
				}
			}
		}
		n := Node{ID: id, Label: id, Kind: NodeClient, Stratum: stratum, Worst: w[id]}
		if off, ok := a.clientOffset(c.Addr, st); ok {
			n.HasOffset, n.Offset = true, int64(off)
		}
		node(n)
		for _, addr := range asked {
			kind := "poll"
			if (named && addr == sync) || (!named && len(asked) == 1) {
				kind = "sync"
			}
			t.Edges = append(t.Edges, Edge{From: id, To: addr.String(), Kind: kind})
		}
	}
	slices.SortFunc(t.Nodes, func(x, y Node) int { return cmp.Or(cmp.Compare(x.Stratum, y.Stratum), cmp.Compare(x.ID, y.ID)) })
	slices.SortFunc(t.Edges, func(x, y Edge) int { return cmp.Or(cmp.Compare(x.From, y.From), cmp.Compare(x.To, y.To)) })
	return t
}
