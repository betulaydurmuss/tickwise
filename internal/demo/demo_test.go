package demo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/tickwise/internal/clock"
	"github.com/betulaydurmuss/tickwise/internal/packet"
	"github.com/betulaydurmuss/tickwise/internal/pcap"
	"github.com/betulaydurmuss/tickwise/internal/policy"
)

func run(t *testing.T, withPolicy bool) *clock.Auditor {
	t.Helper()
	o := clock.DefaultOptions()
	if withPolicy {
		p, err := policy.Load(strings.NewReader(Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		o.Policy = p
	}
	a := clock.New(o)
	skipped := 0
	for _, f := range Frames() {
		p, err := packet.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatal(err)
		}
		if p.SrcPort != 123 && p.DstPort != 123 {
			skipped++
		}
		a.Add(p, Start.Add(f.At))
	}
	if skipped != 60 {
		t.Fatal("other traffic", skipped)
	}
	return a
}

func found(a *clock.Auditor) map[string][]string {
	m := map[string][]string{}
	for _, f := range a.Findings() {
		m[f.Code] = append(m[f.Code], f.Subject)
	}
	for _, s := range m {
		slices.Sort(s)
	}
	return m
}

func TestEveryProblemIsFound(t *testing.T) {
	a := run(t, true)
	got := found(a)
	want := map[string][]string{
		"falseticker":     {"192.0.2.3", "198.51.100.12"},
		"clock-error":     {"192.0.2.18"},
		"stratum-loop":    {"192.0.2.40", "192.0.2.41"},
		"unsynced-server": {"192.0.2.61"},
		"amplification":   {"192.0.2.5"},
		"monlist":         {"192.0.2.5"},
		"kiss-deny":       {"192.0.2.31"},
		"spoofed-reply":   {"192.0.2.12", "192.0.2.13"},
		"offset":          {"192.0.2.19", "192.0.2.3"},
		"jitter":          {"192.0.2.24"},
		"delay":           {"192.0.2.25"},
		"no-auth":         {"192.0.2.18", "192.0.2.30", "192.0.2.31", "192.0.2.42", "192.0.2.80"},
		"policy-drift":    {"192.0.2.40"},
		"unknown-server":  {"192.0.2.61", "198.51.100.50"},
		"old-version":     {"192.0.2.61", "192.0.2.71"},
		"root-distance":   {"192.0.2.5"},
		"stale-reference": {"192.0.2.5"},
		"fast-poll":       {"192.0.2.30"},
		"kiss-rate":       {"192.0.2.30"},
		"control-query":   {"192.0.2.5"},
		"malformed":       {"203.0.113.77"},
		"symmetric":       {"192.0.2.40"},
		"leap-pending":    {"192.0.2.2"},
		"broadcast":       {"192.0.2.254"},
	}
	for code, subjects := range want {
		if !slices.Equal(got[code], subjects) {
			t.Errorf("%s: got %v, want %v", code, got[code], subjects)
		}
	}
	for code := range got {
		if _, ok := want[code]; !ok {
			t.Errorf("unexpected %s on %v", code, got[code])
		}
	}
	s := a.Summary()
	if s.Findings[clock.Bad] != 11 || s.Findings[clock.Warn] != 20 || s.Findings[clock.Info] != 3 || s.Servers != 14 || s.Clients != 28 || s.Bogus != 9 {
		t.Fatalf("%+v", s)
	}
	if !s.HasConsensus || s.Consensus < 0 || s.Consensus > time.Millisecond {
		t.Fatal(s.Consensus)
	}
	byCode := map[string]clock.Finding{}
	for _, f := range a.Findings() {
		byCode[f.Code+" "+f.Subject] = f
	}
	for key, part := range map[string]string{
		"falseticker 192.0.2.3":    "+851ms",
		"clock-error 192.0.2.18":   "+2.70s",
		"stratum-loop 192.0.2.40":  "lab-a → lab-b → lab-a",
		"amplification 192.0.2.5":  "to 198.51.100.200",
		"spoofed-reply 192.0.2.12": "6 replies from 192.0.2.1",
		"spoofed-reply 192.0.2.13": "never asked 203.0.113.66",
		"control-query 192.0.2.5":  "readvar from 203.0.113.99",
		"fast-poll 192.0.2.30":     "every 2.00s",
	} {
		if !strings.Contains(byCode[key].Detail, part) {
			t.Errorf("%s: %q lacks %q", key, byCode[key].Detail, part)
		}
	}
}

func TestPicture(t *testing.T) {
	a := run(t, true)
	ntp3, ok := a.Server(ntp3.addr)
	if !ok || ntp3.Name != "ntp3" || ntp3.Upstream != "198.51.100.12" || ntp3.Offset < 840*time.Millisecond || len(ntp3.Points) == 0 {
		t.Fatalf("%+v", ntp3)
	}
	six, _ := a.Server(ntp6.addr)
	if six.Auth != "nts" || six.Upstream != "2001:db8:1::10" {
		t.Fatalf("%+v", six)
	}
	tr := a.Tree()
	kinds := map[string]int{}
	for _, n := range tr.Nodes {
		kinds[n.Kind]++
	}
	if kinds["refclock"] != 4 || kinds["server"] != 13 || kinds["client"] < 15 {
		t.Fatalf("%v", kinds)
	}
	if len(a.Traces()) < 20 {
		t.Fatal("traces")
	}
}

func TestWithoutPolicy(t *testing.T) {
	got := found(run(t, false))
	for _, code := range []string{"no-auth", "unknown-server", "policy-drift", "jitter"} {
		if len(got[code]) != 0 {
			t.Errorf("%s without a policy: %v", code, got[code])
		}
	}
	if !slices.Equal(got["control-query"], []string{"192.0.2.1", "192.0.2.2", "192.0.2.5"}) {
		t.Fatal(got["control-query"])
	}
	if !slices.Equal(got["falseticker"], []string{"192.0.2.3", "198.51.100.12"}) || !slices.Equal(got["delay"], []string{"192.0.2.25"}) {
		t.Fatal(got)
	}
}

func TestFramesAreStable(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) || len(a) < 1000 {
		t.Fatal(len(a), len(b))
	}
	for i := range a {
		if a[i].At != b[i].At || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Fatalf("frame %d differs", i)
		}
		if i > 0 && a[i].At < a[i-1].At {
			t.Fatal("not sorted")
		}
		if a[i].At < 0 || a[i].At >= Length {
			t.Fatal("outside the capture", a[i].At)
		}
	}
}

func TestWritePcap(t *testing.T) {
	var buf bytes.Buffer
	n, err := WritePcap(&buf)
	if err != nil {
		t.Fatal(err)
	}
	r, err := pcap.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if p.Link != pcap.LinkEthernet || count == 0 && !p.Time.Equal(Start.Add(Frames()[0].At)) {
			t.Fatalf("%+v", p)
		}
		count++
	}
	if count != n {
		t.Fatal(count, n)
	}
	if _, err := WritePcap(failWriter{}); err == nil {
		t.Fatal("write error lost")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestReplayStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan struct{})
	go func() {
		Replay(ctx, 1000, func(pcap.Packet) {
			n++
			if n == 100 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("replay did not stop")
	}
	if n < 100 || n > 1400 {
		t.Fatal(n)
	}
	m := 0
	Replay(context.Background(), 1e9, func(pcap.Packet) { m++ })
	if m != len(Frames()) {
		t.Fatal(m)
	}
}
