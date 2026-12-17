// Package server hosts the panel: a JSON API over the loaded captures, the
// policy and the catalog of checks, a stream that says when captures
// change, an upload endpoint for more capture files and the embedded page.
package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/betulaydurmuss/tickwise/internal/capture"
	"github.com/betulaydurmuss/tickwise/internal/clock"
	"github.com/betulaydurmuss/tickwise/internal/policy"
	"github.com/betulaydurmuss/tickwise/internal/report"
)

// Meta describes the running instance to the panel.
type Meta struct {
	Version string    `json:"version"`
	Started time.Time `json:"started"`
	Mode    string    `json:"mode"`
}

// Options configure New.
type Options struct {
	Set *capture.Set
	Log *slog.Logger
	// Token, when set, must accompany every API request as a bearer token
	// or a token query parameter.
	Token     string
	Meta      Meta
	Heartbeat time.Duration
	// MaxUpload bounds an uploaded capture; uploads are refused when 0.
	MaxUpload int64
}

// Server is an http.Handler.
type Server struct {
	opt Options
	mux *http.ServeMux
}

// New wires the routes.
func New(opt Options) *Server {
	if opt.Heartbeat <= 0 {
		opt.Heartbeat = 15 * time.Second
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	s := &Server{opt: opt, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	s.mux.Handle("GET /api/meta", s.guard(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, struct {
			Meta
			Uploads  bool           `json:"uploads"`
			Policy   bool           `json:"policy"`
			Captures []capture.Info `json:"captures"`
		}{s.opt.Meta, s.opt.MaxUpload > 0, s.opt.Set.Policy() != nil, s.opt.Set.Infos()})
	}))
	s.mux.Handle("GET /api/captures", s.guard(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.opt.Set.Infos())
	}))
	s.mux.Handle("POST /api/captures", s.guard(s.upload))
	s.mux.Handle("GET /api/captures/{id}", s.guard(s.view))
	s.mux.Handle("GET /api/captures/{id}/servers/{addr}", s.guard(s.server))
	s.mux.Handle("GET /api/captures/{id}/clients/{addr}", s.guard(s.client))
	s.mux.Handle("GET /api/captures/{id}/learn", s.guard(s.learn))
	s.mux.Handle("GET /api/captures/{id}/report", s.guard(s.report))
	s.mux.Handle("GET /api/policy", s.guard(s.policy))
	s.mux.Handle("POST /api/policy/check", s.guard(s.checkPolicy))
	s.mux.Handle("GET /api/checks", s.guard(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, clock.Checks)
	}))
	s.mux.Handle("GET /api/stream", s.guard(s.stream))
	s.mux.Handle("GET /", uiHandler())
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	start := time.Now()
	s.mux.ServeHTTP(w, r)
	if r.URL.Path != "/api/stream" {
		s.opt.Log.Debug("http", "method", r.Method, "path", r.URL.Path, "took", time.Since(start))
	}
}

func (s *Server) guard(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Token != "" {
			got := r.URL.Query().Get("token")
			if v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
				got = v
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.opt.Token)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="tickwise"`)
				writeError(w, http.StatusUnauthorized, "missing or wrong token")
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	})
}

func (s *Server) capture(w http.ResponseWriter, r *http.Request) *capture.Capture {
	c := s.opt.Set.Get(r.PathValue("id"))
	if c == nil {
		writeError(w, http.StatusNotFound, "no such capture")
	}
	return c
}

func (s *Server) view(w http.ResponseWriter, r *http.Request) {
	if c := s.capture(w, r); c != nil {
		writeJSON(w, http.StatusOK, c.View())
	}
}

func addrParam(w http.ResponseWriter, r *http.Request) (netip.Addr, bool) {
	a, err := netip.ParseAddr(r.PathValue("addr"))
	if err != nil || a.Zone() != "" {
		writeError(w, http.StatusBadRequest, "not an IP address")
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func findingsAbout(c *capture.Capture, subject string) []clock.Finding {
	out := []clock.Finding{}
	for _, f := range c.View().Findings {
		if f.Subject == subject {
			out = append(out, f)
		}
	}
	return out
}

func orEmpty(ps []clock.Pair) []clock.Pair {
	if ps == nil {
		return []clock.Pair{}
	}
	return ps
}

// TimeSource is a server with the exchanges it is in and the findings
// about it.
type TimeSource struct {
	clock.Server
	PairList    []clock.Pair    `json:"pairList"`
	FindingList []clock.Finding `json:"findingList"`
}

func (s *Server) server(w http.ResponseWriter, r *http.Request) {
	c := s.capture(w, r)
	if c == nil {
		return
	}
	a, ok := addrParam(w, r)
	if !ok {
		return
	}
	sv, pairs, ok := c.Server(a)
	if !ok {
		writeError(w, http.StatusNotFound, "no such server in this capture")
		return
	}
	writeJSON(w, http.StatusOK, TimeSource{Server: sv, PairList: orEmpty(pairs), FindingList: findingsAbout(c, sv.Addr.String())})
}

// ClientDetail is a client with the exchanges it is in and the findings
// about it.
type ClientDetail struct {
	clock.Client
	PairList    []clock.Pair    `json:"pairList"`
	FindingList []clock.Finding `json:"findingList"`
}

func (s *Server) client(w http.ResponseWriter, r *http.Request) {
	c := s.capture(w, r)
	if c == nil {
		return
	}
	a, ok := addrParam(w, r)
	if !ok {
		return
	}
	cl, pairs, ok := c.Client(a)
	if !ok {
		writeError(w, http.StatusNotFound, "no such client in this capture")
		return
	}
	writeJSON(w, http.StatusOK, ClientDetail{Client: cl, PairList: orEmpty(pairs), FindingList: findingsAbout(c, cl.Addr.String())})
}

// Draft is a policy learned from a capture.
type Draft struct {
	Text    string       `json:"text"`
	Skipped []clock.Skip `json:"skipped"`
}

func (s *Server) learn(w http.ResponseWriter, r *http.Request) {
	c := s.capture(w, r)
	if c == nil {
		return
	}
	d := c.Learn()
	var b strings.Builder
	_ = policy.Format(&b, d.Policy, "Learned by tickwise from "+c.Info().Name+".\nIt lists every server that answered: check each one before you trust it.")
	writeJSON(w, http.StatusOK, Draft{Text: b.String(), Skipped: d.Skipped})
}

// PolicyView is the policy in force, structured and as text.
type PolicyView struct {
	Policy *policy.Policy `json:"policy"`
	Text   string         `json:"text"`
}

func (s *Server) policy(w http.ResponseWriter, _ *http.Request) {
	p := s.opt.Set.Policy()
	v := PolicyView{Policy: p}
	if p != nil {
		var b strings.Builder
		_ = policy.Format(&b, p, "")
		v.Text = b.String()
	}
	writeJSON(w, http.StatusOK, v)
}

// PolicyCheck is the result of reading a policy text.
type PolicyCheck struct {
	OK     bool           `json:"ok"`
	Error  string         `json:"error,omitempty"`
	Policy *policy.Policy `json:"policy,omitempty"`
}

func (s *Server) checkPolicy(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "a policy is at most 64 KiB")
		return
	}
	p, err := policy.Load(bytes.NewReader(b), "policy")
	if err != nil {
		writeJSON(w, http.StatusOK, PolicyCheck{Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, PolicyCheck{OK: true, Policy: p})
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	c := s.capture(w, r)
	if c == nil {
		return
	}
	format := r.URL.Query().Get("format")
	ext, ctype := "md", "text/markdown; charset=utf-8"
	switch format {
	case report.JSON:
		ext, ctype = "json", "application/json"
	case report.Table:
		ext, ctype = "txt", "text/plain; charset=utf-8"
	case report.Markdown, "":
		format = report.Markdown
	default:
		writeError(w, http.StatusBadRequest, "format: want markdown, json or table")
		return
	}
	var buf bytes.Buffer
	v := c.View()
	pol := ""
	if p := s.opt.Set.Policy(); p != nil {
		pol = p.Source
	}
	if err := report.Audit(&buf, v, pol, report.Options{Format: format}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	name := strings.TrimSuffix(safeName(v.Info.Name), path.Ext(v.Info.Name))
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="tickwise-%s.%s"`, name, ext))
	_, _ = w.Write(buf.Bytes())
}

// safeName keeps a file name to letters, digits, dot, dash and underscore.
func safeName(s string) string {
	s = path.Base(strings.ReplaceAll(s, `\`, "/"))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 || s == "." || s == "/" {
		return "capture"
	}
	out := b.String()
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// upload reads a capture file posted as the request body.
func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	if s.opt.MaxUpload <= 0 {
		writeError(w, http.StatusForbidden, "uploads are turned off")
		return
	}
	name := safeName(r.URL.Query().Get("name"))
	body := http.MaxBytesReader(w, r.Body, s.opt.MaxUpload)
	// Read into memory first so a refused file leaves no capture behind.
	data, err := io.ReadAll(body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("capture is larger than %d bytes", s.opt.MaxUpload))
			return
		}
		writeError(w, http.StatusBadRequest, "reading upload: "+err.Error())
		return
	}
	probe := capture.New("probe", name, "upload", clock.DefaultOptions())
	if err := probe.ReadFrom(context.Background(), bytes.NewReader(data[:min(len(data), 64<<10)])); err != nil && probe.Info().Format == "" {
		writeError(w, http.StatusUnsupportedMediaType, err.Error())
		return
	}
	c := s.opt.Set.Add(name, "upload")
	if err := c.ReadFrom(r.Context(), bytes.NewReader(data)); err != nil {
		c.SetError(err)
	}
	s.opt.Log.Info("capture uploaded", "name", name, "bytes", len(data), "frames", c.Info().Frames)
	writeJSON(w, http.StatusCreated, c.Info())
}

// stream sends the capture list whenever it changes, at most twice a
// second, plus a heartbeat comment.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	changes, cancel := s.opt.Set.Subscribe()
	defer cancel()
	if err := sse(w, "hello", s.opt.Set.Infos()); err != nil {
		return
	}
	fl.Flush()
	beat := time.NewTicker(s.opt.Heartbeat)
	defer beat.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	dirty := false
	for {
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			if _, err := fmt.Fprint(w, ": beat\n\n"); err != nil {
				return
			}
			fl.Flush()
		case <-changes:
			dirty = true
		case <-tick.C:
			if !dirty {
				continue
			}
			dirty = false
			if err := sse(w, "captures", s.opt.Set.Infos()); err != nil {
				return
			}
			fl.Flush()
		}
	}
}

func sse(w http.ResponseWriter, event string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
	return err
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
