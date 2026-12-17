package clock

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/betulaydurmuss/tickwise/internal/ntp"
	"github.com/betulaydurmuss/tickwise/internal/policy"
)

// Skip is a server left out of a learned policy, and why.
type Skip struct {
	Addr   string `json:"addr"`
	Reason string `json:"reason"`
}

// Draft is a policy learned from a capture, with what was left out.
type Draft struct {
	Policy  *policy.Policy `json:"policy"`
	Skipped []Skip         `json:"skipped"`
}

// culprits are the findings that keep a server out of a learned policy.
var culprits = []string{"falseticker", "unsynced-server", "stratum-loop", "monlist", "amplification"}

// Learn drafts a policy from what was seen: every server that served
// clients and has no finding against its time or its exposure, with the
// stratum it announced, and the authentication every exchange with them
// carried. Limits are left to the defaults.
func (a *Auditor) Learn() Draft {
	d := Draft{Policy: &policy.Policy{Source: "learned", Servers: []policy.Server{}, Control: []netip.Prefix{}}, Skipped: []Skip{}}
	bad := map[string]string{}
	for _, f := range a.Findings() {
		if f.Kind == KindServer && slices.Contains(culprits, f.Code) && bad[f.Subject] == "" {
			bad[f.Subject] = f.Code + " finding"
		}
	}
	addrs := make([]netip.Addr, 0, len(a.servers))
	for addr := range a.servers {
		addrs = append(addrs, addr)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	auth := ""
	for _, addr := range addrs {
		s := a.servers[addr]
		id := addr.String()
		switch {
		case len(s.clients) == 0:
			if s.Replies > 0 || s.Control > 0 {
				d.Skipped = append(d.Skipped, Skip{id, "served no client in client mode"})
			}
			continue
		case bad[id] != "":
			d.Skipped = append(d.Skipped, Skip{id, bad[id]})
			continue
		case s.Stratum < 1 || s.Stratum >= int(ntp.StratumUnsync):
			d.Skipped = append(d.Skipped, Skip{id, fmt.Sprintf("stratum %d", s.Stratum)})
			continue
		}
		ps := policy.Server{Addr: addr, Name: s.Name, MaxStratum: s.Stratum}
		d.Policy.Servers = append(d.Policy.Servers, ps)
		for _, pr := range a.pairsOf(addr, false) {
			if pr.requests > 0 {
				auth = weaker(auth, pr.auth)
			}
		}
	}
	if auth == "symmetric" || auth == "nts" {
		d.Policy.Auth = auth
	}
	return d
}
