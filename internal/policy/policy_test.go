package policy

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const example = `# Time servers clients may use.
server 192.0.2.1 name ntp1 stratum 3
server 2001:db8::123 name ntp6
server ::ffff:192.0.2.2

control 192.0.2.0/28 198.51.100.7   # the monitoring host
control 192.0.2.0/28

max-offset 128ms
max-jitter 20ms
max-delay 100ms
max-distance 1s
auth symmetric
`

func TestLoad(t *testing.T) {
	p, err := Load(strings.NewReader(example), "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Servers) != 3 || len(p.Control) != 2 || p.MaxOffset != 128*time.Millisecond || p.MaxJitter != 20*time.Millisecond ||
		p.MaxDelay != 100*time.Millisecond || p.MaxDistance != time.Second || p.Auth != "symmetric" {
		t.Fatalf("%+v", p)
	}
	s, ok := p.Server(netip.MustParseAddr("192.0.2.1"))
	if !ok || s.Name != "ntp1" || s.MaxStratum != 3 || s.Line != 2 || s.Label() != "ntp1" {
		t.Fatalf("%+v", s)
	}
	s, ok = p.Server(netip.MustParseAddr("::ffff:192.0.2.2"))
	if !ok || s.Label() != "192.0.2.2" {
		t.Fatalf("%+v", s)
	}
	if _, ok := p.Server(netip.MustParseAddr("192.0.2.9")); ok {
		t.Fatal("unlisted server found")
	}
	if !p.ControlAllowed(netip.MustParseAddr("192.0.2.14")) || !p.ControlAllowed(netip.MustParseAddr("198.51.100.7")) || p.ControlAllowed(netip.MustParseAddr("192.0.2.16")) {
		t.Fatal("control")
	}
	if AuthRank("nts") <= AuthRank("symmetric") || AuthRank("symmetric") <= AuthRank("none") || AuthRank("crypto-nak") != 0 {
		t.Fatal("ranks")
	}
	p, err = Load(strings.NewReader("auth none\n"), "x")
	if err != nil || p.Auth != "" {
		t.Fatal(p.Auth, err)
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("broken") }
