package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/betulaydurmuss/tickwise/internal/capture"
	"github.com/betulaydurmuss/tickwise/internal/clock"
	"github.com/betulaydurmuss/tickwise/internal/demo"
	"github.com/betulaydurmuss/tickwise/internal/policy"
	"github.com/betulaydurmuss/tickwise/internal/report"
)

func init() {
	register(command{"audit", "check the time service in captures, against a policy if given", auditCmd})
	register(command{"servers", "list the hosts that answered as NTP servers", serversCmd})
	register(command{"server", "show one server, its exchanges and findings", serverCmd})
	register(command{"clients", "list the hosts that asked for time, by how wrong they are", clientsCmd})
	register(command{"client", "show one client, its exchanges and findings", clientCmd})
	register(command{"tree", "draw who takes time from whom, stratum by stratum", treeCmd})
	register(command{"learn", "write a policy from a capture of a healthy network", learnCmd})
	register(command{"policy", "check a policy file or print an example", policyCmd})
	register(command{"checks", "list the findings tickwise can raise", checksCmd})
}

// loadPolicy reads the policy file named, or returns nil for none.
func loadPolicy(name string) (*policy.Policy, error) {
	if name == "" {
		return nil, nil
	}
	f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.Load(f, filepath.Base(name))
}

// load reads capture files into one capture, "-" meaning standard input.
func load(ctx context.Context, names []string, opt clock.Options, stdin io.Reader) (*capture.Capture, error) {
	label := "stdin"
	if len(names) == 1 && names[0] != "-" {
		label = filepath.Base(names[0])
	} else if len(names) > 1 {
		label = fmt.Sprintf("%d captures", len(names))
	}
	c := capture.New("1", label, strings.Join(names, ", "), opt)
	for _, name := range names {
		if err := readOne(ctx, c, name, stdin); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// readOne adds one file to c. A file that breaks off part way keeps what
// was read and only warns.
func readOne(ctx context.Context, c *capture.Capture, name string, stdin io.Reader) error {
	r := stdin
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	before := c.Info().Frames
	if err := c.ReadFrom(ctx, r); err != nil {
		if c.Info().Frames == before {
			return fmt.Errorf("%s: %w", name, err)
		}
		c.SetError(fmt.Errorf("%s: %w", name, err))
	}
	return nil
}

// captureFlags are the flags every command that reads captures takes.
type captureFlags struct {
	policy *string
}

func addCaptureFlags(fs interface {
	String(name, value, usage string) *string
}) captureFlags {
	return captureFlags{policy: fs.String("policy", "", "policy file naming our time servers, who may query them and the limits")}
}

func (cf captureFlags) open(args []string, stderr io.Writer) (*capture.Capture, *policy.Policy, error) {
	p, err := loadPolicy(*cf.policy)
	if err != nil {
		return nil, nil, err
	}
	names, err := expand(args)
	if err != nil {
		return nil, nil, err
	}
	opt := clock.DefaultOptions()
	opt.Policy = p
	c, err := load(context.Background(), names, opt, os.Stdin)
	if err != nil {
		return nil, nil, err
	}
	in := c.Info()
	if in.Error != "" {
		fmt.Fprintf(stderr, "tickwise: stopped early: %s\n", in.Error)
	}
	if in.Frames > 0 && c.View().Summary.Messages == 0 {
		fmt.Fprintln(stderr, "tickwise: no NTP in the capture: capture with a filter such as \"udp port 123\"")
	}
	return c, p, nil
}

// files checks that a command was given capture files.
func files(fs *flag.FlagSet) error {
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	return nil
}

func auditCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("audit", stderr, "capture.pcap[ng]... (- for stdin)")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	level := fs.String("level", "", "list only findings at this level or worse: info, warn or bad")
	code := fs.String("code", "", "list only this finding, as tickwise checks names it")
	limit := fs.Int("limit", 0, "list at most this many findings (0 for all)")
	failOn := fs.String("fail-on", "", "exit 1 when there is a finding at this level or worse: warn or bad")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	o := report.Options{Format: *format, Level: *level, Code: *code, Limit: *limit}
	if err := o.Check(); err != nil {
		return err
	}
	if *failOn != "" && *failOn != clock.Warn && *failOn != clock.Bad {
		return fmt.Errorf("fail-on %q: want warn or bad", *failOn)
	}
	c, p, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	v := c.View()
	pol := ""
	if p != nil {
		pol = p.Source
	}
	if err := report.Audit(stdout, v, pol, o); err != nil {
		return err
	}
	if *failOn != "" && len(report.Pick(v.Findings, report.Options{Level: *failOn})) > 0 {
		return errFailed
	}
	return nil
}

func serversCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("servers", stderr, "capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	c, _, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	return report.Servers(stdout, c.View().Servers, *format)
}

// hostArgs parses the -addr flag of server and client.
func hostArgs(name, what string, args []string, stderr io.Writer) (netip.Addr, *captureFlags, []string, string, error) {
	fs := newFlags(name, stderr, "-addr address capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	addr := fs.String("addr", "", "address of the "+what)
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return netip.Addr{}, nil, nil, "", err
	}
	if fs.NArg() == 0 || *addr == "" {
		fs.Usage()
		return netip.Addr{}, nil, nil, "", errUsage
	}
	a, err := netip.ParseAddr(*addr)
	if err != nil {
		return a, nil, nil, "", fmt.Errorf("-addr: %w", err)
	}
	return a.Unmap(), &cf, fs.Args(), *format, nil
}

func serverCmd(args []string, stdout, stderr io.Writer) error {
	a, cf, names, format, err := hostArgs("server", "server", args, stderr)
	if err != nil {
		return err
	}
	c, _, err := cf.open(names, stderr)
	if err != nil {
		return err
	}
	s, pairs, ok := c.Server(a)
	if !ok {
		return errors.New("no host answered as a server from that address; run servers to list them")
	}
	return report.Server(stdout, s, pairs, c.View().Findings, format)
}

func clientsCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("clients", stderr, "capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	c, _, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	return report.Clients(stdout, c.View().Clients, *format)
}

func clientCmd(args []string, stdout, stderr io.Writer) error {
	a, cf, names, format, err := hostArgs("client", "client", args, stderr)
	if err != nil {
		return err
	}
	c, _, err := cf.open(names, stderr)
	if err != nil {
		return err
	}
	cl, pairs, ok := c.Client(a)
	if !ok {
		return errors.New("no host asked for time from that address; run clients to list them")
	}
	return report.Client(stdout, cl, pairs, c.View().Findings, format)
}

func treeCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("tree", stderr, "capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table (a drawing), json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	c, _, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	return report.Tree(stdout, c.View().Tree, *format)
}

func learnCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("learn", stderr, "capture.pcap[ng]...")
	out := fs.String("o", "", "write the policy to this file instead of standard output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	names, err := expand(fs.Args())
	if err != nil {
		return err
	}
	c, err := load(context.Background(), names, clock.DefaultOptions(), os.Stdin)
	if err != nil {
		return err
	}
	d := c.Learn()
	for _, s := range d.Skipped {
		fmt.Fprintf(stderr, "tickwise: left out %s: %s\n", s.Addr, s.Reason)
	}
	p := d.Policy
	if len(p.Servers) == 0 {
		return errors.New("no server to trust in this capture: nothing to learn")
	}
	comment := "Learned by tickwise from " + c.Info().Name + ".\nIt lists every server that answered: check each one before you trust it."
	if *out == "" {
		return policy.Format(stdout, p, comment)
	}
	var b strings.Builder
	if err := policy.Format(&b, p, comment); err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote a policy with %s to %s\n", count(len(p.Servers), "server"), *out)
	return err
}

func policyCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("policy", stderr, "")
	check := fs.String("check", "", "check a policy file and print it as tickwise reads it")
	example := fs.Bool("example", false, "print the policy of the demo capture as an example")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *check != "":
		p, err := loadPolicy(*check)
		if err != nil {
			return err
		}
		return policy.Format(stdout, p, fmt.Sprintf("%s: %s, %s allowed to query.", p.Source, count(len(p.Servers), "server"), count(len(p.Control), "control prefix")))
	case *example:
		_, err := io.WriteString(stdout, demo.Policy)
		return err
	}
	fs.Usage()
	return errUsage
}

func checksCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("checks", stderr, "")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return report.Checks(stdout, *format)
}

// count writes n with its noun, plural when n is not one.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "x") {
		return fmt.Sprintf("%d %ses", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
