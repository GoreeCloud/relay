package outbound

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/relay"
)

var (
	key1 = bytes.Repeat([]byte{1}, 32)
	key2 = bytes.Repeat([]byte{2}, 32)
	loop = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
)

type queue struct {
	mu       sync.Mutex
	endpoint string
	event    string
	attempt  int
	denied   bool
	left     int
	remain   time.Duration
	prepared int
	reaped   int
	outcome  Outcome
	retry    time.Duration
	finish   func(context.Context) error
}

func (q *queue) Claim(context.Context, time.Duration) (Claim, bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.left == 0 {
		return Claim{}, false, nil
	}
	q.left--
	return Claim{ID: 1, Generation: 1, Attempt: max(1, q.attempt), Subscriber: "main"}, true, nil
}
func (q *queue) Prepare(context.Context, Claim) (Content, bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.prepared++
	remain := q.remain
	if remain == 0 {
		remain = time.Minute
	}
	return Content{Source: "urn:example:source", EventID: q.event, Endpoint: q.endpoint, Body: []byte(`{"n":1}`), Remaining: remain}, !q.denied, nil
}
func (q *queue) Finish(ctx context.Context, _ Claim, o Outcome, retry time.Duration) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.outcome, q.retry = o, retry
	if q.finish != nil {
		return q.finish(ctx)
	}
	return ctx.Err()
}
func (q *queue) Reap(context.Context) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.reaped++
	return 0, nil
}

func serve(t *testing.T, h http.HandlerFunc) (*httptest.Server, Target) {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL)
	port, _ := strconv.ParseUint(u.Port(), 10, 16)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return s, Target{Keys: [][]byte{key1, key2}, Private: loop, Ports: []uint16{uint16(port)}, Roots: roots}
}

func run(t *testing.T, ctx context.Context, q *queue, target Target, opts Options) string {
	t.Helper()
	var reason string
	opts.Observe = func(name string, _ Outcome, r string) {
		if name != "main" {
			t.Error("observer got", name)
		}
		reason = r
	}
	w, err := New(q, map[string]Target{"main": target}, opts)
	if err != nil {
		t.Fatal(err)
	}
	q.left = 1
	if worked, err := w.RunOnce(ctx); !worked || err != nil {
		t.Fatal(worked, err)
	}
	return reason
}

func TestSendsExactSignedRequest(t *testing.T) {
	var got error
	s, target := serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts, _ := strconv.ParseInt(r.Header.Get("Webhook-Timestamp"), 10, 64)
		for _, key := range [][]byte{key1, key2} { // a receiver holding either key can verify
			if err := relay.Verify([][]byte{key}, r.Header.Get("Webhook-Id"), ts, body, r.Header.Get("Webhook-Signature"), time.Now(), time.Minute); err != nil {
				got = err
			}
		}
		if r.Header.Get("Webhook-Id") != MessageID("urn:example:source", "one") {
			got = errors.New("unexpected message ID")
		}
		if r.Method != "POST" || r.URL.Path != "/hook" || r.Header.Get("Content-Type") != "application/cloudevents+json" || string(body) != `{"n":1}` {
			got = errors.New("unexpected request")
		}
		w.WriteHeader(204)
	})
	q := &queue{endpoint: s.URL + "/hook", event: "one"}
	if reason := run(t, t.Context(), q, target, Options{}); q.outcome != Accepted || reason != "acknowledged" || got != nil {
		t.Fatal(q.outcome, reason, got)
	}
}

func TestResponseOutcomes(t *testing.T) {
	followed := false
	var status int
	var after string
	s, target := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed = true
			return
		}
		w.Header().Set("Location", "/elsewhere")
		w.Header().Set("Retry-After", after)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, strings.Repeat("x", 100<<10))
	})
	for _, tc := range []struct {
		status  int
		after   string
		outcome Outcome
		low, hi time.Duration
	}{
		{200, "", Accepted, 0, time.Hour}, {202, "", Accepted, 0, time.Hour},
		{301, "", Rejected, 0, time.Hour}, {307, "", Rejected, 0, time.Hour},
		{400, "", Rejected, 0, time.Hour}, {401, "", Rejected, 0, time.Hour}, {410, "", Rejected, 0, time.Hour},
		{408, "", Retry, 2 * time.Second, 5 * time.Second}, {500, "", Retry, 2 * time.Second, 5 * time.Second},
		{429, "120", Retry, 2 * time.Minute, 2 * time.Minute}, {503, "60000", Retry, time.Hour, time.Hour},
		{503, "-5", Retry, 2 * time.Second, 5 * time.Second}, {503, "junk", Retry, 2 * time.Second, 5 * time.Second},
	} {
		status, after = tc.status, tc.after
		q := &queue{endpoint: s.URL, event: "one"}
		run(t, t.Context(), q, target, Options{})
		if q.outcome != tc.outcome || q.retry < tc.low || q.retry > tc.hi {
			t.Error(tc.status, tc.after, q.outcome, q.retry)
		}
	}
	if followed {
		t.Error("redirect was followed")
	}
}

func TestDestinationGuard(t *testing.T) {
	hits := 0
	s, target := serve(t, func(http.ResponseWriter, *http.Request) { hits++ })
	port := strconv.Itoa(int(target.Ports[0]))
	change := func(f func(*Target)) Target { c := target; f(&c); return c }
	closed := change(func(c *Target) { c.Private = nil })
	for name, tc := range map[string]struct {
		target   Target
		endpoint string
		outcome  Outcome
		reason   string
	}{
		"loopback address":       {closed, s.URL, Rejected, "destination_denied"},
		"name resolving inside":  {closed, "https://localhost:" + port, Rejected, "destination_denied"},
		"mapped address":         {closed, "https://[::ffff:127.0.0.1]:" + port, Rejected, "destination_denied"},
		"metadata service":       {target, "https://169.254.169.254:" + port, Rejected, "destination_denied"},
		"other private network":  {target, "https://192.168.1.1:" + port, Rejected, "destination_denied"},
		"port not allowed":       {change(func(c *Target) { c.Ports = nil }), s.URL, Rejected, "destination_denied"},
		"plain http":             {target, "http://127.0.0.1:" + port, Rejected, "bad_endpoint"},
		"credentials in address": {target, "https://a:b@127.0.0.1:" + port, Rejected, "bad_endpoint"},
		"untrusted certificate":  {change(func(c *Target) { c.Roots = x509.NewCertPool() }), s.URL, Retry, "unreachable"},
	} {
		q := &queue{endpoint: tc.endpoint, event: "one"}
		if reason := run(t, t.Context(), q, tc.target, Options{}); q.outcome != tc.outcome || reason != tc.reason {
			t.Error(name, q.outcome, reason)
		}
	}
	if hits != 0 {
		t.Error("a refused destination received a request")
	}
}

func TestProxyEnvironmentIsIgnored(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	s, target := serve(t, func(http.ResponseWriter, *http.Request) {})
	q := &queue{endpoint: s.URL, event: "one"}
	if run(t, t.Context(), q, target, Options{}); q.outcome != Accepted {
		t.Error(q.outcome)
	}
}

func TestMessageIDCoversSourceAndEvent(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range [][2]string{{"urn:a", "1"}, {"urn:b", "1"}, {"urn:a", "2"}, {"urn:a1", ""}, {"urn:", "a1"}, {"urn:a", "has.dot"}} {
		id := MessageID(p[0], p[1])
		if seen[id] || len(id) != 44 || strings.Contains(id, ".") || id != MessageID(p[0], p[1]) {
			t.Error(p, id)
		}
		seen[id] = true
	}
}

func TestAddressPolicy(t *testing.T) {
	for _, a := range []string{"0.0.0.0", "10.1.2.3", "100.64.0.1", "100.127.255.255", "127.0.0.1", "169.254.169.254", "172.31.0.1",
		"192.0.0.8", "192.168.0.1", "198.19.0.1", "203.0.113.9", "224.0.0.1", "255.255.255.255", "::", "::1", "::ffff:10.0.0.1",
		"::7f00:1", "64:ff9b::7f00:1", "64:ff9b:1::1", "100::1", "2001::1", "2001:db8::1", "2002:7f00:1::", "3fff::1", "5f00::1",
		"fc00::1", "fd00::1", "fe80::1", "fe80::1%eth0", "2606:4700::1%eth0", "ff02::1"} {
		if permitted(netip.MustParseAddr(a), nil) {
			t.Error("permitted", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "100.63.255.255", "100.128.0.1", "172.32.0.1", "192.0.1.1", "2606:4700::1111", "2a00:1450::1", "::ffff:1.1.1.1"} {
		if !permitted(netip.MustParseAddr(a), nil) {
			t.Error("refused", a)
		}
	}
	mesh := prefixes("100.64.0.0/10")
	if !permitted(netip.MustParseAddr("100.73.0.1"), mesh) || !permitted(netip.MustParseAddr("::ffff:100.73.0.1"), mesh) ||
		permitted(netip.MustParseAddr("10.0.0.1"), mesh) {
		t.Error("private allowance is not exact")
	}
	for _, p := range []string{"0.0.0.0/0", "169.254.0.0/16", "169.254.169.254/32", "8.8.8.0/24", "192.0.0.0/8", "::/0", "fe80::/10", "10.0.0.1/8"} {
		if checkPrivate(prefixes(p)) == nil {
			t.Error("opened", p)
		}
	}
	if checkPrivate([]netip.Prefix{{}}) == nil {
		t.Error("opened an invalid prefix")
	}
}

func TestContentIsNotRequestedOrSentWithoutPermission(t *testing.T) {
	hits := 0
	s, target := serve(t, func(http.ResponseWriter, *http.Request) { hits++ })
	q := &queue{endpoint: s.URL, event: "one", denied: true}
	if reason := run(t, t.Context(), q, target, Options{}); q.outcome != Retry || reason != "not_permitted" {
		t.Error(q.outcome, reason)
	}
	q = &queue{endpoint: s.URL, event: "one", left: 1}
	w, err := New(q, map[string]Target{"someone-else": target}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.RunOnce(t.Context()); err != nil || q.prepared != 0 || q.outcome != Retry {
		t.Error("unconfigured subscriber", err, q.prepared, q.outcome)
	}
	q = &queue{endpoint: s.URL, event: "one", remain: 50 * time.Millisecond}
	if reason := run(t, t.Context(), q, target, Options{}); reason != "lease_too_short" {
		t.Error(reason)
	}
	if hits != 0 {
		t.Error("something was sent")
	}
}

func TestSlowEndpointAndShutdown(t *testing.T) {
	gate, arrived := make(chan struct{}), make(chan struct{}, 2)
	release := sync.OnceFunc(func() { close(gate) })
	s, target := serve(t, func(http.ResponseWriter, *http.Request) { arrived <- struct{}{}; <-gate })
	defer release()
	q := &queue{endpoint: s.URL, event: "one"}
	start := time.Now()
	if reason := run(t, t.Context(), q, target, Options{Timeout: 200 * time.Millisecond}); reason != "unreachable" || time.Since(start) > 3*time.Second {
		t.Error(reason, time.Since(start))
	}
	<-arrived
	// Stopped mid-request: the request finishes and its real result is recorded.
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-arrived; cancel(); release() }()
	q = &queue{endpoint: s.URL, event: "one", finish: func(ctx context.Context) error { return ctx.Err() }}
	if run(t, ctx, q, target, Options{}); q.outcome != Accepted {
		t.Error(q.outcome)
	}
}

func TestDelayGrowsAndStaysBounded(t *testing.T) {
	w := &Worker{opts: Options{BaseDelay: 4 * time.Second, MaxDelay: 20 * time.Second}}
	for range 200 {
		for attempt, step := range map[int]time.Duration{1: 4, 2: 8, 3: 16, 4: 20, 11: 20} {
			if d := w.delay(attempt, 0); d < step*time.Second/2 || d > step*time.Second {
				t.Fatal(attempt, d)
			}
		}
	}
	if w.delay(12, 0) != 4*time.Second || w.delay(1, time.Hour) != 20*time.Second {
		t.Error("bounds")
	}
}

func TestRunStopsReportsAndReaps(t *testing.T) {
	s, target := serve(t, func(http.ResponseWriter, *http.Request) {})
	failure := errors.New("lease lost")
	q := &queue{endpoint: s.URL, event: "one", left: 3, finish: func(context.Context) error { return failure }}
	w, err := New(q, map[string]Target{"main": target}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	reports := 0
	done := make(chan struct{})
	go func() {
		w.Run(ctx, 0, func(err error) {
			if reports++; !errors.Is(err, failure) || reports == 3 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
	if reports != 3 || q.reaped != 1 {
		t.Error(reports, q.reaped)
	}
}

func TestConfigurationIsRejected(t *testing.T) {
	good := Target{Keys: [][]byte{key1}}
	for name, tc := range map[string]struct {
		target Target
		opts   Options
	}{
		"no key":         {Target{}, Options{}},
		"weak key":       {Target{Keys: [][]byte{[]byte("short")}}, Options{}},
		"public prefix":  {Target{Keys: [][]byte{key1}, Private: prefixes("0.0.0.0/0")}, Options{}},
		"long lease":     {good, Options{Lease: time.Hour}},
		"timeout ≥ half": {good, Options{Lease: 10 * time.Second, Timeout: 6 * time.Second}},
		"short delay":    {good, Options{BaseDelay: time.Millisecond}},
		"long delay":     {good, Options{MaxDelay: 2 * time.Hour}},
	} {
		if _, err := New(&queue{}, map[string]Target{"main": tc.target}, tc.opts); err == nil {
			t.Error("accepted", name)
		}
	}
	if _, err := New(nil, nil, Options{}); err == nil {
		t.Error("accepted nil queue")
	}
}
