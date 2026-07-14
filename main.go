// blip — a tiny terminal radar for your services.
//
// Give blip a list of hosts, ports, or URLs and it draws a live, color-coded
// dashboard of what's alive, how fast each endpoint responds, its uptime, and a
// rolling latency sparkline — from a single zero-dependency Go file.
//
//	blip api=https://example.com  db=localhost:5432  10.0.0.5:8080
//
// Flags come before targets: `blip -i 1 host:port ...`. Run `blip -h` for more.
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const version = "0.1.0"

// Sparkline ramp, low -> high.
var spark = []rune("▁▂▃▄▅▆▇█")

// Endpoint states.
const (
	stateUp       = "up"
	stateDegraded = "degraded"
	stateDown     = "down"
	stateUnknown  = "?"
)

// Files blip reads targets from when none are given on the command line.
var defaultFiles = []string{"Blipfile", "blip.txt", ".blip"}

var labelRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]+$`)
var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// ---------------------------------------------------------------------------
// Colours (blanked out when colour is disabled)
// ---------------------------------------------------------------------------
type palette struct {
	reset, dim, bold, green, red, yellow, cyan, grey string
}

func colors(enabled bool) palette {
	if !enabled {
		return palette{}
	}
	return palette{
		reset:  "\x1b[0m",
		dim:    "\x1b[2m",
		bold:   "\x1b[1m",
		green:  "\x1b[32m",
		red:    "\x1b[31m",
		yellow: "\x1b[33m",
		cyan:   "\x1b[36m",
		grey:   "\x1b[90m",
	}
}

// ---------------------------------------------------------------------------
// Target model
// ---------------------------------------------------------------------------
type sample struct {
	ok bool
	ms float64
}

// Target is one thing blip watches, plus its rolling runtime state.
type Target struct {
	label   string
	kind    string // "tcp" or "http"
	host    string
	port    int
	path    string
	useSSL  bool
	display string

	history   []sample
	upCount   int
	total     int
	state     string
	lastMS    float64
	hasMS     bool
	detail    string
	changedAt time.Time
}

func (t *Target) uptime() float64 {
	if t.total == 0 {
		return 0
	}
	return float64(t.upCount) / float64(t.total) * 100
}

func (t *Target) apply(r probeResult) {
	if r.state != t.state {
		t.changedAt = time.Now()
	}
	t.state, t.lastMS, t.hasMS, t.detail = r.state, r.ms, r.ok, r.detail
	t.history = append(t.history, sample{ok: r.ok, ms: r.ms})
	if len(t.history) > 48 {
		t.history = t.history[len(t.history)-48:]
	}
	t.total++
	if r.state == stateUp || r.state == stateDegraded {
		t.upCount++
	}
}

func parseTarget(spec string) (*Target, error) {
	label := ""
	if i := strings.IndexByte(spec, '='); i >= 0 {
		if maybe := spec[:i]; labelRe.MatchString(maybe) {
			label, spec = maybe, spec[i+1:]
		}
	}

	if strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://") {
		u, err := url.Parse(spec)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("could not parse URL: %q", spec)
		}
		useSSL := u.Scheme == "https"
		port := 80
		if useSSL {
			port = 443
		}
		if p := u.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		}
		path := u.Path
		if path == "" {
			path = "/"
		}
		if u.RawQuery != "" {
			path += "?" + u.RawQuery
		}
		lbl := label
		if lbl == "" {
			lbl = u.Hostname()
		}
		return &Target{label: lbl, kind: "http", host: u.Hostname(), port: port, path: path, useSSL: useSSL, display: spec, state: stateUnknown}, nil
	}

	i := strings.LastIndexByte(spec, ':')
	if i < 0 {
		return nil, fmt.Errorf("target %q needs a port (e.g. %s:80) or a full URL (https://…)", spec, spec)
	}
	host, portS := spec[:i], spec[i+1:]
	port, err := strconv.Atoi(portS)
	if err != nil {
		return nil, fmt.Errorf("invalid port in target %q", spec)
	}
	lbl := label
	if lbl == "" {
		lbl = host
	}
	return &Target{label: lbl, kind: "tcp", host: host, port: port, display: fmt.Sprintf("%s:%d", host, port), state: stateUnknown}, nil
}

// ---------------------------------------------------------------------------
// Probes
// ---------------------------------------------------------------------------
type probeResult struct {
	state  string
	ms     float64
	ok     bool
	detail string
}

func probe(t *Target, timeout time.Duration, insecure bool) probeResult {
	if t.kind == "tcp" {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(t.host, strconv.Itoa(t.port)), timeout)
		if err != nil {
			return probeResult{state: stateDown, detail: shortError(err)}
		}
		conn.Close()
		return probeResult{state: stateUp, ms: msSince(start), ok: true, detail: "open"}
	}
	return probeHTTP(t, timeout, insecure)
}

func probeHTTP(t *Target, timeout time.Duration, insecure bool) probeResult {
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: insecure},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		// Don't follow redirects — a 3xx still means the server is alive.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	do := func(method string) (int, error) {
		req, err := http.NewRequest(method, t.display, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("User-Agent", "blip/"+version)
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}

	start := time.Now()
	status, err := do("HEAD")
	if err != nil {
		return probeResult{state: stateDown, detail: shortError(err)}
	}
	if status == 405 || status == 501 { // server dislikes HEAD — ask again with GET.
		if s, e := do("GET"); e == nil {
			status = s
		}
	}
	state := stateUp
	if status >= 400 {
		state = stateDegraded
	}
	return probeResult{state: state, ms: msSince(start), ok: true, detail: strconv.Itoa(status)}
}

func msSince(start time.Time) float64 { return float64(time.Since(start).Microseconds()) / 1000.0 }

func shortError(err error) string {
	msg := err.Error()
	// Trim noisy Go network-error prefixes down to the useful part.
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	if utf8.RuneCountInString(msg) > 25 {
		r := []rune(msg)
		msg = string(r[:24]) + "…"
	}
	return msg
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------
func sparkline(history []sample, width int, c palette) string {
	if width < 1 {
		width = 1
	}
	if len(history) > width {
		history = history[len(history)-width:]
	}
	lo, hi := 0.0, 0.0
	first := true
	for _, s := range history {
		if !s.ok {
			continue
		}
		if first || s.ms < lo {
			lo = s.ms
		}
		if first || s.ms > hi {
			hi = s.ms
		}
		first = false
	}
	if first { // all down
		return c.grey + strings.Repeat("·", len(history)) + c.reset
	}
	span := hi - lo
	if span == 0 {
		span = 1
	}
	var b strings.Builder
	for _, s := range history {
		if !s.ok {
			b.WriteString(c.red + "×" + c.reset)
			continue
		}
		idx := int((s.ms - lo) / span * float64(len(spark)-1))
		b.WriteRune(spark[idx])
	}
	return b.String()
}

func stateStyle(state string, c palette) (string, string) {
	switch state {
	case stateUp:
		return c.green, "●"
	case stateDegraded:
		return c.yellow, "◐"
	case stateDown:
		return c.red, "○"
	default:
		return c.grey, "·"
	}
}

func fmtLatency(ms float64, ok bool) string {
	if !ok {
		return "   —  "
	}
	if ms >= 1000 {
		return fmt.Sprintf("%5.2fs", ms/1000)
	}
	return fmt.Sprintf("%5.0fms", ms)
}

func pad(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n > width {
		r := []rune(s)
		return string(r[:width-1]) + "…"
	}
	return s + strings.Repeat(" ", width-n)
}

func render(targets []*Target, started time.Time, interval time.Duration, c palette) string {
	cols := terminalWidth()
	labelW, addrW := 6, 10
	for _, t := range targets {
		if n := utf8.RuneCountInString(t.label); n > labelW {
			labelW = n
		}
		if n := utf8.RuneCountInString(t.display); n > addrW {
			addrW = n
		}
	}
	labelW = min(labelW, 22)
	addrW = min(addrW, 30)
	fixed := 2 + labelW + 1 + addrW + 1 + 8 + 1 + 6 + 3
	sparkW := clamp(cols-fixed, 8, 48)

	up, deg, down := 0, 0, 0
	for _, t := range targets {
		switch t.state {
		case stateUp:
			up++
		case stateDegraded:
			deg++
		case stateDown:
			down++
		}
	}
	clock := time.Now().Format("15:04:05")

	ruleW := min(cols, fixed+sparkW)
	var lines []string
	lines = append(lines, fmt.Sprintf("%s%sblip%s %s· radar for your services%s   %s%s · every %s · up %s%s",
		c.bold, c.cyan, c.reset, c.grey, c.reset, c.grey, clock, trimDur(interval), fmtElapsed(time.Since(started)), c.reset))
	lines = append(lines, c.grey+strings.Repeat("─", ruleW)+c.reset)

	ordered := make([]*Target, len(targets))
	copy(ordered, targets)
	sort.SliceStable(ordered, func(i, j int) bool {
		return rank(ordered[i]) < rank(ordered[j]) ||
			(rank(ordered[i]) == rank(ordered[j]) && ordered[i].label < ordered[j].label)
	})

	for _, t := range ordered {
		color, dot := stateStyle(t.state, c)
		detail := ""
		if t.state == stateDegraded || t.state == stateDown {
			detail = " " + c.grey + t.detail + c.reset
		}
		lines = append(lines, fmt.Sprintf("%s%s%s %s%s%s %s%s%s %s%s%s %s%4.0f%%%s %s%s",
			color, dot, c.reset,
			c.bold, pad(t.label, labelW), c.reset,
			c.grey, pad(t.display, addrW), c.reset,
			color, fmtLatency(t.lastMS, t.hasMS), c.reset,
			c.grey, t.uptime(), c.reset,
			sparkline(t.history, sparkW, c), detail))
	}

	lines = append(lines, c.grey+strings.Repeat("─", ruleW)+c.reset)
	lines = append(lines, fmt.Sprintf("%s▲ %d up%s   %s◐ %d degraded%s   %s▽ %d down%s   %sCtrl-C to quit%s",
		c.green, up, c.reset, c.yellow, deg, c.reset, c.red, down, c.reset, c.grey, c.reset))
	return strings.Join(lines, "\n")
}

// rank puts down first, then degraded, then up — so problems float to the top.
func rank(t *Target) int {
	switch t.state {
	case stateDown:
		return 0
	case stateDegraded:
		return 1
	default:
		return 2
	}
}

func fmtElapsed(d time.Duration) string {
	s := int(d.Seconds())
	switch {
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		return fmt.Sprintf("%dm%02ds", s/60, s%60)
	default:
		return fmt.Sprintf("%dh%02dm", s/3600, (s%3600)/60)
	}
}

func trimDur(d time.Duration) string {
	return strings.TrimSuffix(strings.TrimSuffix(d.String(), "m0s"), "0s") // "2s", "1.5s"
}

// ---------------------------------------------------------------------------
// Run loop
// ---------------------------------------------------------------------------
func runTick(targets []*Target, timeout time.Duration, insecure bool) {
	var wg sync.WaitGroup
	results := make([]probeResult, len(targets))
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t *Target) {
			defer wg.Done()
			results[i] = probe(t, timeout, insecure)
		}(i, t)
	}
	wg.Wait()
	for i, t := range targets {
		t.apply(results[i])
	}
}

type jsonTarget struct {
	Label     string   `json:"label"`
	Target    string   `json:"target"`
	State     string   `json:"state"`
	LatencyMS *float64 `json:"latency_ms"`
	UptimePct float64  `json:"uptime_pct"`
	Detail    string   `json:"detail"`
}

func jsonSnapshot(targets []*Target) string {
	out := struct {
		TS      string       `json:"ts"`
		Targets []jsonTarget `json:"targets"`
	}{TS: time.Now().Format(time.RFC3339)}
	for _, t := range targets {
		jt := jsonTarget{Label: t.label, Target: t.display, State: t.state, UptimePct: round1(t.uptime()), Detail: t.detail}
		if t.hasMS {
			v := round2(t.lastMS)
			jt.LatencyMS = &v
		}
		out.Targets = append(out.Targets, jt)
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func loadTargets(args []string) []string {
	if len(args) > 0 {
		return args
	}
	for _, name := range defaultFiles {
		data, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		var specs []string
		for _, line := range strings.Split(string(data), "\n") {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			if line = strings.TrimSpace(line); line != "" {
				specs = append(specs, line)
			}
		}
		if len(specs) > 0 {
			fmt.Fprintf(os.Stderr, "reading targets from %s\n", name)
			return specs
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Terminal helpers (stdlib only)
// ---------------------------------------------------------------------------
func isTTY() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

// terminalWidth uses $COLUMNS, then `stty size`, then falls back to 80 —
// keeping blip dependency-free (no golang.org/x/term).
func terminalWidth() int {
	if v := os.Getenv("COLUMNS"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			return n
		}
	}
	cmd := exec.Command("stty", "size")
	cmd.Stdin = os.Stdin
	if out, err := cmd.Output(); err == nil {
		parts := strings.Fields(string(out))
		if len(parts) == 2 {
			if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 {
				return n
			}
		}
	}
	return 80
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }
func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
func main() {
	var (
		interval float64
		timeout  float64
		once     bool
		asJSON   bool
		insecure bool
		noColor  bool
		showVer  bool
	)
	fs := flag.NewFlagSet("blip", flag.ExitOnError)
	fs.Float64Var(&interval, "interval", 2, "seconds between checks")
	fs.Float64Var(&interval, "i", 2, "seconds between checks (shorthand)")
	fs.Float64Var(&timeout, "timeout", 3, "probe timeout in seconds")
	fs.Float64Var(&timeout, "t", 3, "probe timeout in seconds (shorthand)")
	fs.BoolVar(&once, "once", false, "check once and exit (0 if all up, else 1)")
	fs.BoolVar(&once, "1", false, "check once and exit (shorthand)")
	fs.BoolVar(&asJSON, "json", false, "emit JSON per tick instead of a dashboard")
	fs.BoolVar(&insecure, "insecure", false, "skip TLS certificate verification")
	fs.BoolVar(&noColor, "no-color", false, "disable ANSI colours")
	fs.BoolVar(&showVer, "version", false, "print version")
	fs.BoolVar(&showVer, "V", false, "print version (shorthand)")
	fs.Usage = usage
	fs.Parse(os.Args[1:])

	if showVer {
		fmt.Println("blip", version)
		return
	}

	useColor := isTTY() && !noColor && os.Getenv("NO_COLOR") == ""
	c := colors(useColor)

	specs := loadTargets(fs.Args())
	if len(specs) == 0 {
		fmt.Fprintln(os.Stderr, "blip: no targets given. Try `blip google.com:443` or `blip -h`.")
		os.Exit(2)
	}

	var targets []*Target
	for _, spec := range specs {
		t, err := parseTarget(spec)
		if err != nil {
			fmt.Fprintln(os.Stderr, "blip:", err)
			os.Exit(2)
		}
		targets = append(targets, t)
	}

	interv := time.Duration(interval * float64(time.Second))
	tmout := time.Duration(timeout * float64(time.Second))
	live := isTTY() && !once && !asJSON
	started := time.Now()

	if live {
		fmt.Print("\x1b[2J\x1b[H\x1b[?25l") // clear screen, home, hide cursor
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		go func() { <-sig; fmt.Print("\x1b[?25h\n"); os.Exit(0) }()
	}

	for {
		runTick(targets, tmout, insecure)

		switch {
		case asJSON:
			fmt.Println(jsonSnapshot(targets))
		case live:
			frame := render(targets, started, interv, c)
			var b strings.Builder
			b.WriteString("\x1b[H")
			for _, l := range strings.Split(frame, "\n") {
				b.WriteString(l + "\x1b[K\n")
			}
			b.WriteString("\x1b[J")
			fmt.Print(b.String())
		default:
			fmt.Println(ansiRe.ReplaceAllString(render(targets, started, interv, c), ""))
		}

		if once {
			break
		}
		time.Sleep(interv)
	}

	allUp := true
	for _, t := range targets {
		if t.state != stateUp {
			allUp = false
			break
		}
	}
	if !allUp {
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `blip `+version+` — a tiny terminal radar for your services.

usage:
  blip [flags] <target> [target ...]

a target is one of:
  host:port                 TCP connect check      (e.g. 10.0.0.5:5432)
  http(s)://url             HTTP status check      (e.g. https://x.com/health)
  label=target              named                  (e.g. db=10.0.0.5:5432)

flags (must come before targets):
  -i, --interval  seconds between checks   (default 2)
  -t, --timeout   probe timeout in seconds (default 3)
  -1, --once      check once and exit (0 if all up, else 1)
      --json      emit JSON per tick instead of the dashboard
      --insecure  skip TLS certificate verification
      --no-color  disable ANSI colours (also respects NO_COLOR)
  -V, --version   print version

examples:
  blip google.com:443 localhost:5432
  blip -i 1 api=https://example.com/health db=10.0.0.5:5432
  blip --once --json api=https://example.com    # CI-friendly
`)
}
