package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/tickwise/internal/capture"
	"github.com/betulaydurmuss/tickwise/internal/clock"
	"github.com/betulaydurmuss/tickwise/internal/demo"
	"github.com/betulaydurmuss/tickwise/internal/policy"
)

var demoView capture.View
var demoCap *capture.Capture

func view(t *testing.T) capture.View {
	t.Helper()
	if demoCap == nil {
		p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		o := clock.DefaultOptions()
		o.Policy = p
		c := capture.New("1", "demo.pcap", "demo.pcap", o)
		var buf bytes.Buffer
		if _, err := demo.WritePcap(&buf); err != nil {
			t.Fatal(err)
		}
		if err := c.ReadFrom(context.Background(), &buf); err != nil {
			t.Fatal(err)
		}
		demoCap, demoView = c, c.View()
	}
	return demoView
}

func TestOptions(t *testing.T) {
	for _, o := range []Options{{Format: "xml"}, {Format: Table, Level: "loud"}, {Format: Table, Code: "nope"}, {Format: Table, Limit: -1}} {
		if o.Check() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	fs := view(t).Findings
	if got := Pick(fs, Options{Level: clock.Bad}); len(got) != 11 || got[len(got)-1].Level != clock.Bad {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Code: "monlist"}); len(got) != 1 {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Limit: 2}); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestAudit(t *testing.T) {
	v := view(t)
	var b strings.Builder
	if err := Audit(&b, v, "demo.policy", Options{Format: Table, Limit: 3}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"demo.pcap  ethernet  1407 frames over 9m57s, policy demo.policy: time is wrong or under attack",
		"14 servers, 28 clients; 1347 NTP messages, 581 exchanges matched, 9 replies answering nothing",
		"the servers agree on a time +", "findings: 11 bad, 20 warn, 3 info",
		"falseticker  gps-south 198.51.100.12",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
	if strings.Count(out, "\nbad ") != 3 {
		t.Fatal(out)
	}

	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Table, Code: "kiss"}); err != nil || !strings.Contains(b.String(), "No findings.") || !strings.Contains(b.String(), "no policy") {
		t.Fatal(b.String(), err)
	}

	b.Reset()
	if err := Audit(&b, v, "demo.policy", Options{Format: JSON, Level: clock.Bad}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Summary  clock.Summary   `json:"summary"`
		Findings []clock.Finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(b.String()), &got); err != nil || len(got.Findings) != 11 || got.Summary.Servers != 14 {
		t.Fatal(err, got.Summary)
	}

	b.Reset()
	if err := Audit(&b, v, "demo.policy", Options{Format: Markdown, Code: "spoofed-reply"}); err != nil {
		t.Fatal(err)
	}
	md := b.String()
	for _, want := range []string{"# Time audit: demo.pcap", "## Servers", "| 192.0.2.3 | ntp3 | 2 |", "### bad: Reply that answers no request", "*What to do:*"} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q in\n%s", want, md)
		}
	}
	if Audit(&b, v, "", Options{Format: "xml"}) == nil {
		t.Fatal("bad format accepted")
	}
}

func TestVerdict(t *testing.T) {
	for want, s := range map[string]clock.Summary{
		"time is wrong or under attack": {Findings: map[string]int{clock.Bad: 1}},
		"needs attention":               {Findings: map[string]int{clock.Warn: 2, clock.Info: 1}},
		"clean":                         {Findings: map[string]int{clock.Info: 1}},
	} {
		if Verdict(s) != want {
			t.Errorf("%v: %s", s.Findings, Verdict(s))
		}
	}
	if Worst(clock.Summary{}) != "" {
		t.Fatal("worst of nothing")
	}
}

func TestListings(t *testing.T) {
	v := view(t)
	var b strings.Builder
	if err := Servers(&b, v.Servers, Table); err != nil || !strings.Contains(b.String(), "16 (unsynced)  INIT") || !strings.Contains(b.String(), "2001:db8:1::10 (hash)") {
		t.Fatal(b.String(), err)
	}
	b.Reset()
	if err := Servers(&b, v.Servers, Markdown); err != nil || !strings.HasPrefix(b.String(), "| Server | Name |") {
		t.Fatal(b.String(), err)
	}
	b.Reset()
	if err := Clients(&b, v.Clients, Table); err != nil || !strings.Contains(b.String(), "192.0.2.18 ") || !strings.Contains(b.String(), "+2.70s") {
		t.Fatal(b.String(), err)
	}
	b.Reset()
	if err := Clients(&b, v.Clients, JSON); err != nil || !strings.HasPrefix(b.String(), "[") {
		t.Fatal(err)
	}
	b.Reset()
	if err := Tree(&b, v.Tree, Table); err != nil {
		t.Fatal(err)
	}
	tree := b.String()
	for _, want := range []string{
		"GPS (reference clock)\n└─ gps-east  198.51.100.10  stratum 1",
		"   └─ ntp1  192.0.2.1  stratum 2",
		"198.51.100.77 (not in the capture)",
		"│  └─ lab-a (loop)",
		"also asks ntp2, ntp3",
	} {
		if !strings.Contains(tree, want) {
			t.Fatalf("missing %q in\n%s", want, tree)
		}
	}
	b.Reset()
	if err := Tree(&b, v.Tree, Markdown); err != nil || !strings.HasPrefix(b.String(), "```\n") {
		t.Fatal(err)
	}
	b.Reset()
	if err := Tree(&b, v.Tree, JSON); err != nil || !strings.Contains(b.String(), "\"nodes\"") {
		t.Fatal(err)
	}
	b.Reset()
	if err := Checks(&b, Table); err != nil || strings.Count(b.String(), "\n") != len(clock.Checks)+1 {
		t.Fatal(b.String(), err)
	}
	b.Reset()
	if err := Checks(&b, Markdown); err != nil || !strings.Contains(b.String(), "## monlist (bad)") {
		t.Fatal(err)
	}
	b.Reset()
	if err := Checks(&b, JSON); err != nil || !strings.HasPrefix(b.String(), "[") {
		t.Fatal(err)
	}
	for _, f := range []func() error{
		func() error { return Servers(&b, nil, "xml") },
		func() error { return Clients(&b, nil, "xml") },
		func() error { return Tree(&b, clock.Tree{}, "xml") },
		func() error { return Checks(&b, "xml") },
		func() error { return Server(&b, clock.Server{}, nil, nil, "xml") },
		func() error { return Client(&b, clock.Client{}, nil, nil, "xml") },
	} {
		if f() == nil {
			t.Error("bad format accepted")
		}
	}
}

func TestHostPages(t *testing.T) {
	v := view(t)
	s, pairs, _ := demoCap.Server(netip.MustParseAddr("192.0.2.1"))
	var b strings.Builder
	if err := Server(&b, s, pairs, v.Findings, Table); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"ntp1 192.0.2.1\n", "kiss codes             RATE 75", "EXCHANGES", "192.0.2.30  192.0.2.1", "FINDINGS\nNone."} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
	lab, pairs, _ := demoCap.Server(netip.MustParseAddr("192.0.2.40"))
	b.Reset()
	if err := Server(&b, lab, pairs, v.Findings, Markdown); err != nil || !strings.Contains(b.String(), "# lab-a 192.0.2.40") || !strings.Contains(b.String(), "symmetric, symmetric mode") || !strings.Contains(b.String(), "- bad stratum-loop") {
		t.Fatal(b.String(), err)
	}
	b.Reset()
	if err := Server(&b, lab, nil, nil, JSON); err != nil || !strings.Contains(b.String(), "\"pairList\": []") {
		t.Fatal(b.String(), err)
	}
	nas, _, _ := demoCap.Server(netip.MustParseAddr("192.0.2.61"))
	b.Reset()
	_ = Server(&b, nas, nil, v.Findings, Table)
	if !strings.Contains(b.String(), "alarm (unsynchronised)") || !strings.Contains(b.String(), "Exchanges") && !strings.Contains(b.String(), "None.") {
		t.Fatal(b.String())
	}
	ntp2, _, _ := demoCap.Server(netip.MustParseAddr("192.0.2.2"))
	b.Reset()
	_ = Server(&b, ntp2, nil, nil, Table)
	if !strings.Contains(b.String(), "second to add") {
		t.Fatal(b.String())
	}

	c, pairs, _ := demoCap.Client(netip.MustParseAddr("192.0.2.18"))
	b.Reset()
	if err := Client(&b, c, pairs, v.Findings, Table); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"192.0.2.18\n30 requests, 30 replies", "offset from consensus  +2.70s", "- bad clock-error"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("missing %q in\n%s", want, b.String())
		}
	}
	b.Reset()
	if err := Client(&b, c, nil, nil, JSON); err != nil || !strings.Contains(b.String(), "\"findingList\": []") {
		t.Fatal(err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestHelpers(t *testing.T) {
	if mdEscape("a|b*c_d`e<f\ng\\") != `a\|b\*c\_d\`+"`"+`e&lt;f g\\` {
		t.Fatal(mdEscape("a|b*c_d`e<f\ng\\"))
	}
	if plural(1, "reply") != "1 reply" || plural(2, "reply") != "2 replies" || plural(3, "server") != "3 servers" {
		t.Fatal("plural")
	}
	if clockTime(time.Time{}) != "-" || Dur(1500*time.Microsecond) != "2ms" || Dur(1234*time.Millisecond) != "1.2s" || Dur(90*time.Second) != "1m30s" {
		t.Fatal(Dur(1500 * time.Microsecond))
	}
	if stratum(0) != "-" || stratum(3) != "3" || leap(0) != "none" || leap(2) != "second to delete" || short(0) != "-" || offset(false, 1) != "-" {
		t.Fatal("helpers")
	}
	if Audit(failWriter{}, view(t), "", Options{Format: Table}) == nil {
		t.Fatal("write error lost")
	}
}
