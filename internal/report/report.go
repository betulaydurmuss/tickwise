// Package report writes what the auditor found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/tickwise/internal/capture"
	"github.com/betulaydurmuss/tickwise/internal/clock"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown:
		return nil
	}
	return fmt.Errorf("format %q is not table, json or markdown", f)
}

// Options filter the findings of an audit.
type Options struct {
	Format string
	// Level keeps findings at this level or worse.
	Level string
	// Code keeps one kind of finding.
	Code  string
	Limit int
}

// Check reports options that make no sense.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	switch o.Level {
	case "", clock.Info, clock.Warn, clock.Bad:
	default:
		return fmt.Errorf("level %q is not info, warn or bad", o.Level)
	}
	if o.Code != "" && clock.CheckFor(o.Code).Why == "" {
		return fmt.Errorf("no finding is called %q; see tickwise checks", o.Code)
	}
	if o.Limit < 0 {
		return fmt.Errorf("limit %d is negative", o.Limit)
	}
	return nil
}

// Pick returns the findings the options keep.
func Pick(fs []clock.Finding, o Options) []clock.Finding {
	out := []clock.Finding{}
	for _, f := range fs {
		if o.Level != "" && clock.Rank(f.Level) < clock.Rank(o.Level) {
			continue
		}
		if o.Code != "" && f.Code != o.Code {
			continue
		}
		out = append(out, f)
		if o.Limit > 0 && len(out) == o.Limit {
			break
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// table writes rows under a header, aligned for the terminal or as a
// Markdown table. Markdown cells are escaped.
func table(b *strings.Builder, md bool, head []string, rows [][]string) error {
	if md {
		b.WriteString("| " + strings.Join(head, " | ") + " |\n|")
		b.WriteString(strings.Repeat("---|", len(head)) + "\n")
		for _, r := range rows {
			cells := make([]string, len(r))
			for i, c := range r {
				cells[i] = mdEscape(c)
			}
			b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
		return nil
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(head, "\t")))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

func flush(w io.Writer, b *strings.Builder, err error) error {
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// Audit writes the summary and the findings of a capture.
func Audit(w io.Writer, v capture.View, policyName string, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	fs := Pick(v.Findings, o)
	switch o.Format {
	case JSON:
		return writeJSON(w, struct {
			Info     capture.Info    `json:"info"`
			Summary  clock.Summary   `json:"summary"`
			Findings []clock.Finding `json:"findings"`
		}{v.Info, v.Summary, fs})
	case Markdown:
		return auditMarkdown(w, v, policyName, fs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", headline(v, policyName), counts(v))
	if len(fs) == 0 {
		b.WriteString("No findings.\n")
		return flush(w, &b, nil)
	}
	rows := make([][]string, 0, len(fs))
	for _, f := range fs {
		rows = append(rows, []string{f.Level, f.Code, subject(f), fmt.Sprint(f.Count), clockTime(f.Last), f.Detail})
	}
	return flush(w, &b, table(&b, false, []string{"level", "finding", "subject", "seen", "last", "detail"}, rows))
}

// subject names what a finding is about: its label and, when they differ,
// its address.
func subject(f clock.Finding) string {
	if f.Label == "" || f.Label == f.Subject {
		return f.Subject
	}
	return f.Label + " " + f.Subject
}

// Worst is the worst level among a summary's findings, or "".
func Worst(s clock.Summary) string {
	for _, l := range []string{clock.Bad, clock.Warn, clock.Info} {
		if s.Findings[l] > 0 {
			return l
		}
	}
	return ""
}

// Verdict sums up a summary in a few words.
func Verdict(s clock.Summary) string {
	switch Worst(s) {
	case clock.Bad:
		return "time is wrong or under attack"
	case clock.Warn:
		return "needs attention"
	}
	return "clean"
}

func headline(v capture.View, policyName string) string {
	pol := "no policy"
	if policyName != "" {
		pol = "policy " + policyName
	}
	return fmt.Sprintf("%s  %s  %s over %s, %s: %s", v.Info.Name, v.Info.Link, plural(v.Info.Frames, "frame"), Dur(time.Duration(v.Summary.Seconds*float64(time.Second))), pol, Verdict(v.Summary))
}

func counts(v capture.View) string {
	s := v.Summary
	line := fmt.Sprintf("%s, %s; %s, %s matched",
		plural(s.Servers, "server"), plural(s.Clients, "client"), plural(s.Messages, "NTP message"), plural(s.Matched, "exchange"))
	if s.Bogus > 0 {
		line += fmt.Sprintf(", %s answering nothing", plural(s.Bogus, "reply"))
	}
	if n := s.DroppedServers + s.DroppedClients + s.DroppedFindings + s.DroppedPending; n > 0 {
		line += fmt.Sprintf("; %d over the limits", n)
	}
	if s.HasConsensus {
		line += fmt.Sprintf("\nthe servers agree on a time %s from the capture's clock", clock.Signed(s.Consensus))
	}
	return line + fmt.Sprintf("\nfindings: %d bad, %d warn, %d info", s.Findings[clock.Bad], s.Findings[clock.Warn], s.Findings[clock.Info])
}

func auditMarkdown(w io.Writer, v capture.View, policyName string, fs []clock.Finding) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Time audit: %s\n\n", mdEscape(v.Info.Name))
	fmt.Fprintf(&b, "%s\n\n%s\n", mdEscape(headline(v, policyName)), mdEscape(strings.ReplaceAll(counts(v), "\n", "\n\n")))
	if len(v.Servers) > 0 {
		b.WriteString("\n## Servers\n\n")
		if err := table(&b, true, serverHead, serverRows(v.Servers)); err != nil {
			return err
		}
	}
	b.WriteString("\n## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range fs {
		c := clock.CheckFor(f.Code)
		fmt.Fprintf(&b, "### %s: %s\n\n**%s** %s, seen %d times, last at %s.\n\n%s\n\n%s\n\n*What to do:* %s\n\n",
			f.Level, mdEscape(f.Title), f.Code, mdEscape(subject(f)), f.Count, clockTime(f.Last), mdEscape(f.Detail), mdEscape(c.Why), mdEscape(c.Fix))
	}
	return flush(w, &b, nil)
}

var serverHead = []string{"Server", "Name", "Stratum", "Refid", "Upstream", "Offset", "Jitter", "Delay", "Root dist", "Clients", "Replies", "Auth", "Policy", "Worst"}

func offset(has bool, d time.Duration) string {
	if !has {
		return "-"
	}
	return clock.Signed(d)
}

func stratum(s int) string {
	switch {
	case s == 0:
		return "-"
	case s >= 16:
		return "16 (unsynced)"
	}
	return fmt.Sprint(s)
}

func short(d time.Duration) string {
	if d == 0 {
		return "-"
	}
	return clock.Short(d)
}

func serverRows(ss []clock.Server) [][]string {
	rows := make([][]string, 0, len(ss))
	for _, s := range ss {
		rows = append(rows, []string{
			s.Addr.String(), orDash(s.Name), stratum(s.Stratum), orDash(s.RefID), orDash(s.Upstream), offset(s.HasOffset, s.Offset),
			short(s.Jitter), short(s.Delay), short(s.RootDistance), fmt.Sprint(s.Clients), fmt.Sprint(s.Replies), orDash(s.Auth), orDash(s.Policy), orDash(s.Worst),
		})
	}
	return rows
}

// Servers writes one line per server.
func Servers(w io.Writer, ss []clock.Server, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, ss)
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, serverHead, serverRows(ss)))
}

var clientHead = []string{"Client", "Version", "Mode", "Servers", "Offset", "Jitter", "Delay", "Requests", "Replies", "Auth", "Worst"}

func clientRows(cs []clock.Client) [][]string {
	rows := make([][]string, 0, len(cs))
	for _, c := range cs {
		rows = append(rows, []string{
			c.Addr.String(), fmt.Sprint(c.Version), orDash(c.Mode), orDash(strings.Join(c.Servers, ", ")), offset(c.HasOffset, c.Offset),
			short(c.Jitter), short(c.Delay), fmt.Sprint(c.Requests), fmt.Sprint(c.Replies), orDash(c.Auth), orDash(c.Worst),
		})
	}
	return rows
}

// Clients writes one line per client.
func Clients(w io.Writer, cs []clock.Client, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, cs)
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, clientHead, clientRows(cs)))
}

var pairHead = []string{"Client", "Server", "Requests", "Replies", "Offset", "Jitter", "Delay", "Poll", "Auth"}

func pairRows(ps []clock.Pair) [][]string {
	rows := make([][]string, 0, len(ps))
	for _, p := range ps {
		auth := orDash(p.Auth)
		if p.Symmetric {
			auth += ", symmetric mode"
		}
		rows = append(rows, []string{
			p.Client, p.Server, fmt.Sprint(p.Requests), fmt.Sprint(p.Replies), offset(p.HasOffset, p.Offset),
			short(p.Jitter), short(p.Delay), short(p.Poll), auth,
		})
	}
	return rows
}

// about keeps the findings about one address.
func about(fs []clock.Finding, subject string) []clock.Finding {
	out := []clock.Finding{}
	for _, f := range fs {
		if f.Subject == subject {
			out = append(out, f)
		}
	}
	return out
}

// detail writes the parts every host page has: settings, pairs, findings.
func detail(w io.Writer, title, lead string, rows [][]string, pairs []clock.Pair, mine []clock.Finding, format string) error {
	md := format == Markdown
	var b strings.Builder
	head := func(s string) {
		if md {
			fmt.Fprintf(&b, "\n## %s\n\n", s)
		} else {
			fmt.Fprintf(&b, "\n%s\n", strings.ToUpper(s))
		}
	}
	if md {
		fmt.Fprintf(&b, "# %s\n\n", mdEscape(title))
	} else {
		fmt.Fprintf(&b, "%s\n", title)
	}
	b.WriteString(lead + "\n")
	head("Settings")
	if err := table(&b, md, []string{"Field", "Value"}, rows); err != nil {
		return err
	}
	head("Exchanges")
	if len(pairs) == 0 {
		b.WriteString("None.\n")
	} else if err := table(&b, md, pairHead, pairRows(pairs)); err != nil {
		return err
	}
	head("Findings")
	if len(mine) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range mine {
		fmt.Fprintf(&b, "- %s %s (%dx, last %s): %s\n", f.Level, f.Code, f.Count, clockTime(f.Last), mdOr(md, f.Detail))
	}
	return flush(w, &b, nil)
}

// Server writes one server in full, with its exchanges and findings.
func Server(w io.Writer, s clock.Server, pairs []clock.Pair, fs []clock.Finding, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	mine := about(fs, s.Addr.String())
	if pairs == nil {
		pairs = []clock.Pair{}
	}
	if format == JSON {
		return writeJSON(w, struct {
			clock.Server
			PairList    []clock.Pair    `json:"pairList"`
			FindingList []clock.Finding `json:"findingList"`
		}{s, pairs, mine})
	}
	kisses := make([]string, 0, len(s.Kisses))
	for k, n := range s.Kisses {
		kisses = append(kisses, fmt.Sprintf("%s %d", k, n))
	}
	slices.Sort(kisses)
	rows := [][]string{
		{"stratum", stratum(s.Stratum)},
		{"reference", orDash(s.RefID)},
		{"upstream", orDash(s.Upstream)},
		{"leap indicator", leap(s.Leap)},
		{"version", fmt.Sprint(s.Version)},
		{"modes", orDash(strings.Join(s.Modes, ", "))},
		{"offset from consensus", offset(s.HasOffset, s.Offset)},
		{"jitter", short(s.Jitter)},
		{"root delay", short(s.RootDelay)},
		{"root dispersion", short(s.RootDisp)},
		{"root distance", short(s.RootDistance)},
		{"reference age", short(s.RefAge)},
		{"authentication", orDash(s.Auth)},
		{"kiss codes", orDash(strings.Join(kisses, ", "))},
		{"control answers", fmt.Sprint(s.Control)},
		{"policy", orDash(s.Policy)},
	}
	lead := fmt.Sprintf("%s to %s, first %s, last %s", plural(s.Replies, "reply"), plural(s.Clients, "client"), clockTime(s.First), clockTime(s.Last))
	return detail(w, s.Label()+" "+s.Addr.String(), lead, rows, pairs, mine, format)
}

// Client writes one client in full, with its exchanges and findings.
func Client(w io.Writer, c clock.Client, pairs []clock.Pair, fs []clock.Finding, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	mine := about(fs, c.Addr.String())
	if pairs == nil {
		pairs = []clock.Pair{}
	}
	if format == JSON {
		return writeJSON(w, struct {
			clock.Client
			PairList    []clock.Pair    `json:"pairList"`
			FindingList []clock.Finding `json:"findingList"`
		}{c, pairs, mine})
	}
	rows := [][]string{
		{"version", fmt.Sprint(c.Version)},
		{"mode", orDash(c.Mode)},
		{"stratum", stratum(c.Stratum)},
		{"reference", orDash(c.RefID)},
		{"offset from consensus", offset(c.HasOffset, c.Offset)},
		{"jitter", short(c.Jitter)},
		{"delay", short(c.Delay)},
		{"authentication", orDash(c.Auth)},
	}
	lead := fmt.Sprintf("%s, %s, first %s, last %s", plural(c.Requests, "request"), plural(c.Replies, "reply"), clockTime(c.First), clockTime(c.Last))
	return detail(w, c.Addr.String(), lead, rows, pairs, mine, format)
}

func leap(l uint8) string {
	switch l {
	case 1:
		return "second to add"
	case 2:
		return "second to delete"
	case 3:
		return "alarm (unsynchronised)"
	}
	return "none"
}

// Tree writes the stratum tree, each clock under the one it takes time
// from.
func Tree(w io.Writer, t clock.Tree, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, t)
	}
	nodes := map[string]clock.Node{}
	for _, n := range t.Nodes {
		nodes[n.ID] = n
	}
	children := map[string][]string{}
	hasParent := map[string]bool{}
	polls := map[string][]string{}
	for _, e := range t.Edges {
		if e.Kind == "sync" {
			children[e.To] = append(children[e.To], e.From)
			hasParent[e.From] = true
		} else {
			polls[e.From] = append(polls[e.From], e.To)
		}
	}
	order := func(ids []string) {
		slices.SortFunc(ids, func(x, y string) int {
			return cmp.Or(cmp.Compare(nodes[x].Stratum, nodes[y].Stratum), cmp.Compare(x, y))
		})
	}
	md := format == Markdown
	var b strings.Builder
	if md {
		b.WriteString("```\n")
	}
	seen := map[string]bool{}
	var walk func(id, prefix string, lastChild, top bool)
	walk = func(id, prefix string, lastChild, top bool) {
		n := nodes[id]
		branch, next := "├─ ", prefix+"│  "
		if lastChild {
			branch, next = "└─ ", prefix+"   "
		}
		if top {
			branch, next = "", ""
		}
		fmt.Fprintf(&b, "%s%s%s\n", prefix, branch, nodeLine(n, polls[id], nodes))
		if seen[id] {
			return
		}
		seen[id] = true
		kids := children[id]
		order(kids)
		for i, k := range kids {
			if seen[k] {
				fmt.Fprintf(&b, "%s%s%s (loop)\n", next, "└─ ", nodes[k].Label)
				continue
			}
			walk(k, next, i == len(kids)-1, false)
		}
	}
	var roots []string
	for _, n := range t.Nodes {
		if !hasParent[n.ID] {
			roots = append(roots, n.ID)
		}
	}
	order(roots)
	for _, r := range roots {
		walk(r, "", true, true)
	}
	// What is left hangs on a loop.
	var rest []string
	for _, n := range t.Nodes {
		if !seen[n.ID] {
			rest = append(rest, n.ID)
		}
	}
	order(rest)
	for _, r := range rest {
		if !seen[r] {
			walk(r, "", true, true)
		}
	}
	if md {
		b.WriteString("```\n")
	}
	return flush(w, &b, nil)
}

func nodeLine(n clock.Node, polls []string, nodes map[string]clock.Node) string {
	var parts []string
	label := n.Label
	switch n.Kind {
	case clock.NodeRefclock:
		label += " (reference clock)"
	case clock.NodeExternal:
		label += " (not in the capture)"
	}
	parts = append(parts, label)
	if n.Label != n.ID && n.Kind != clock.NodeRefclock && n.Kind != clock.NodeExternal {
		parts = append(parts, n.ID)
	}
	if n.Kind == clock.NodeServer || n.Kind == clock.NodeClient {
		parts = append(parts, "stratum "+stratum(n.Stratum))
	}
	if n.HasOffset {
		parts = append(parts, clock.Signed(time.Duration(n.Offset)))
	}
	if n.Worst != "" {
		parts = append(parts, "["+n.Worst+"]")
	}
	if len(polls) > 0 {
		names := make([]string, 0, len(polls))
		for _, p := range polls {
			names = append(names, nodes[p].Label)
		}
		slices.Sort(names)
		parts = append(parts, "also asks "+strings.Join(names, ", "))
	}
	return strings.Join(parts, "  ")
}

// Checks writes the catalog of findings.
func Checks(w io.Writer, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, clock.Checks)
	case Markdown:
		var b strings.Builder
		for _, c := range clock.Checks {
			fmt.Fprintf(&b, "## %s (%s)\n\n**%s.** %s\n\n*What to do:* %s\n\n", c.Code, c.Level, mdEscape(c.Title), mdEscape(c.Why), mdEscape(c.Fix))
		}
		return flush(w, &b, nil)
	}
	rows := make([][]string, 0, len(clock.Checks))
	for _, c := range clock.Checks {
		rows = append(rows, []string{c.Level, c.Code, c.Title})
	}
	var b strings.Builder
	return flush(w, &b, table(&b, false, []string{"level", "code", "title"}, rows))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func mdOr(md bool, s string) string {
	if md {
		return mdEscape(s)
	}
	return s
}

// mdEscape keeps text from being read as Markdown or breaking a table.
func mdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "*", `\*`, "_", `\_`, "`", "\\`", "<", "&lt;", "\n", " ").Replace(s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "y") {
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(noun, "y"))
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// clockTime writes a time of day, or a dash for none.
func clockTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("15:04:05")
}

// Dur writes a duration rounded for reading.
func Dur(d time.Duration) string {
	switch {
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}
