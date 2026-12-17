# Contributing

Issues and pull requests are welcome.

- Keep to the standard library; tickwise has no dependencies and should
  stay that way.
- Run `go test -race ./...` and `golangci-lint run` before opening a pull
  request.
- New detections are the most useful contribution. A finding needs an
  entry in `internal/clock/catalog.go` that says why it matters and what to
  do, a rule in the engine, and a test in `clock_test.go` that plays the
  exchanges through the small simulator at the top of that file.
- A finding that is wrong is the next most useful report. Paste the output
  of `tickwise audit -format markdown`, or a small capture filtered to
  `udp port 123` with anything private replaced: addresses swapped for the
  documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and
  2001:db8::/32 keep it shareable.
- The demo office is built by hand in `internal/demo`; a new problem
  belongs there with an expectation in `demo_test.go`.
- The panel is plain HTML, CSS and JavaScript under `internal/server/ui`.
  The content security policy forbids inline scripts and styles, including
  `style` attributes in markup.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
