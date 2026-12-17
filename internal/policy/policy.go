// Package policy reads the time policy of a network: which servers clients
// may take time from, how far clocks may stray, how exchanges must be
// authenticated and who may send control queries.
//
//	# Time servers clients may use.
//	server 192.0.2.1 name ntp1 stratum 3
//	server 2001:db8::123 name ntp6
//
//	# Who may ask servers for their state with ntpq or ntpdc.
//	control 192.0.2.0/28
//
//	max-offset 128ms
//	max-jitter 20ms
//	max-delay 100ms
//	max-distance 1s
//	auth symmetric
package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Server is a time server clients may use.
type Server struct {
	Addr netip.Addr `json:"addr"`
	Name string     `json:"name,omitempty"`
	// MaxStratum is the highest stratum it may announce; 0 means any.
	MaxStratum int `json:"maxStratum,omitempty"`
	Line       int `json:"line"`
}

// Label is the name, or the address when there is none.
func (s Server) Label() string {
	if s.Name != "" {
		return s.Name
	}
	return s.Addr.String()
}

// Auth levels, weakest first.
var authLevels = []string{"none", "symmetric", "nts"}

// AuthRank orders authentication: none, symmetric (also a crypto-NAK
// counts as none), nts.
func AuthRank(a string) int { return max(0, slices.Index(authLevels, a)) }

// Policy is a parsed policy file.
type Policy struct {
	Source  string         `json:"source"`
	Servers []Server       `json:"servers"`
	Control []netip.Prefix `json:"control"`
	// Limits; zero means the default of the engine.
	MaxOffset   time.Duration `json:"maxOffset,omitempty"`
	MaxJitter   time.Duration `json:"maxJitter,omitempty"`
	MaxDelay    time.Duration `json:"maxDelay,omitempty"`
	MaxDistance time.Duration `json:"maxDistance,omitempty"`
	// Auth is the least authentication exchanges must carry, "" for none
	// required.
	Auth string `json:"auth,omitempty"`
}

// Server finds a listed server.
func (p *Policy) Server(a netip.Addr) (Server, bool) {
	a = a.Unmap()
	for _, s := range p.Servers {
		if s.Addr == a {
			return s, true
		}
	}
	return Server{}, false
}

// ControlAllowed reports whether a may send control queries.
func (p *Policy) ControlAllowed(a netip.Addr) bool {
	a = a.Unmap()
	return slices.ContainsFunc(p.Control, func(pr netip.Prefix) bool { return pr.Contains(a) })
}

const maxLine = 64 << 10

// Load reads a policy. The first problem is returned as "source:line:
// message" and nothing is loaded.
func Load(r io.Reader, source string) (*Policy, error) {
	p := &Policy{Source: source, Servers: []Server{}, Control: []netip.Prefix{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), maxLine)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		if err := p.statement(f, line); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, line, err)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%s:%d: line longer than %d bytes", source, line+1, maxLine)
		}
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

func (p *Policy) statement(f []string, line int) error {
	switch f[0] {
	case "server":
		return p.server(f, line)
	case "control":
		if len(f) < 2 {
			return errors.New("control needs at least one address or prefix")
		}
		for _, s := range f[1:] {
			pr, err := prefix(s)
			if err != nil {
				return err
			}
			if !slices.Contains(p.Control, pr) {
				p.Control = append(p.Control, pr)
			}
		}
		return nil
	case "max-offset", "max-jitter", "max-delay", "max-distance":
		if len(f) != 2 {
			return fmt.Errorf("%s needs one duration, such as 128ms", f[0])
		}
		d, err := time.ParseDuration(f[1])
		if err != nil || d <= 0 || d > time.Hour {
			return fmt.Errorf("%s: %q is not a duration between 1ns and 1h", f[0], f[1])
		}
		switch f[0] {
		case "max-offset":
			p.MaxOffset = d
		case "max-jitter":
			p.MaxJitter = d
		case "max-delay":
			p.MaxDelay = d
		default:
			p.MaxDistance = d
		}
		return nil
	case "auth":
		if len(f) != 2 || !slices.Contains(authLevels, f[1]) {
			return errors.New("auth takes none, symmetric or nts")
		}
		p.Auth = f[1]
		if p.Auth == "none" {
			p.Auth = ""
		}
		return nil
	}
	return fmt.Errorf("unknown statement %q", f[0])
}

func prefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		pr, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not a prefix", s)
		}
		if pr.Masked() != pr {
			return netip.Prefix{}, fmt.Errorf("prefix %s has host bits set; did you mean %s?", s, pr.Masked())
		}
		return pr, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an address or prefix", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func (p *Policy) server(f []string, line int) error {
	if len(f) < 2 {
		return errors.New("server needs an address")
	}
	a, err := netip.ParseAddr(f[1])
	if err != nil || a.Zone() != "" {
		return fmt.Errorf("%q is not an IP address", f[1])
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLinkLocalUnicast() && !a.IsLoopback() {
		return fmt.Errorf("%s is not a unicast address", a)
	}
	if _, ok := p.Server(a); ok {
		return fmt.Errorf("server %s is listed twice", a)
	}
	s := Server{Addr: a, Line: line}
	for i := 2; i < len(f); i += 2 {
		if i+1 >= len(f) {
			return fmt.Errorf("%s needs a value", f[i])
		}
		v := f[i+1]
		switch f[i] {
		case "name":
			s.Name = v
		case "stratum":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 15 {
				return fmt.Errorf("stratum %q is not between 1 and 15", v)
			}
			s.MaxStratum = n
		default:
			return fmt.Errorf("unknown server option %q", f[i])
		}
	}
	p.Servers = append(p.Servers, s)
	return nil
}

// Format writes a policy in the form Load reads, with a comment on top.
func Format(w io.Writer, p *Policy, comment string) error {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(comment), "\n") {
		if l != "" {
			fmt.Fprintf(&b, "# %s\n", l)
		}
	}
	if len(p.Servers) > 0 {
		b.WriteString("\n")
	}
	for _, s := range p.Servers {
		fmt.Fprintf(&b, "server %s", s.Addr)
		if s.Name != "" {
			fmt.Fprintf(&b, " name %s", s.Name)
		}
		if s.MaxStratum > 0 {
			fmt.Fprintf(&b, " stratum %d", s.MaxStratum)
		}
		b.WriteString("\n")
	}
	if len(p.Control) > 0 {
		b.WriteString("\ncontrol")
		for _, pr := range p.Control {
			if pr.IsSingleIP() {
				fmt.Fprintf(&b, " %s", pr.Addr())
			} else {
				fmt.Fprintf(&b, " %s", pr)
			}
		}
		b.WriteString("\n")
	}
	limits := []struct {
		name string
		d    time.Duration
	}{{"max-offset", p.MaxOffset}, {"max-jitter", p.MaxJitter}, {"max-delay", p.MaxDelay}, {"max-distance", p.MaxDistance}}
	sep := "\n"
	for _, l := range limits {
		if l.d > 0 {
			fmt.Fprintf(&b, "%s%s %s\n", sep, l.name, l.d)
			sep = ""
		}
	}
	if p.Auth != "" {
		fmt.Fprintf(&b, "%sauth %s\n", sep, p.Auth)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
