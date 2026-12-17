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

func TestLoadErrors(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"server", "needs an address"},
		{"server ntp.example", "not an IP address"},
		{"server fe80::1%eth0", "not an IP address"},
		{"server 224.0.1.1", "not a unicast address"},
		{"server 192.0.2.1\nserver 192.0.2.1", ":2: server 192.0.2.1 is listed twice"},
		{"server 192.0.2.1 name", "name needs a value"},
		{"server 192.0.2.1 stratum 16", "not between 1 and 15"},
		{"server 192.0.2.1 pref high", "unknown server option"},
		{"control", "at least one"},
		{"control 192.0.2.1/24", "host bits set; did you mean 192.0.2.0/24"},
		{"control 192.0.2.0/40", "not a prefix"},
		{"control somewhere", "not an address or prefix"},
		{"max-offset", "needs one duration"},
		{"max-offset fast", "not a duration"},
		{"max-jitter -1s", "not a duration"},
		{"max-delay 2h", "not a duration"},
		{"auth md5", "none, symmetric or nts"},
		{"restrict default", "unknown statement"},
	} {
		_, err := Load(strings.NewReader(c.text), "p")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.text, err, c.want)
		}
	}
	long := "server 192.0.2.1 name " + strings.Repeat("x", maxLine)
	if _, err := Load(strings.NewReader(long), "p"); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatal(err)
	}
	if _, err := Load(failReader{}, "p"); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatal(err)
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("broken") }

func TestFormatRoundTrip(t *testing.T) {
	p, err := Load(strings.NewReader(example), "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := Format(&b, p, "Written back.\nTwo lines."); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "# Written back.\n# Two lines.\n\nserver 192.0.2.1 name ntp1 stratum 3\n") ||
		!strings.Contains(b.String(), "control 192.0.2.0/28 198.51.100.7\n") || !strings.Contains(b.String(), "auth symmetric\n") {
		t.Fatal(b.String())
	}
	q, err := Load(strings.NewReader(b.String()), "again")
	if err != nil {
		t.Fatal(err)
	}
	var c strings.Builder
	_ = Format(&c, q, "Written back.\nTwo lines.")
	if c.String() != b.String() {
		t.Fatalf("not stable:\n%s\n---\n%s", b.String(), c.String())
	}
	var e strings.Builder
	_ = Format(&e, &Policy{}, "")
	if e.String() != "" {
		t.Fatal(e.String())
	}
}
