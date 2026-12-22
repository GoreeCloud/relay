package ingress

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/relay"
)

var (
	now  = time.Unix(1_800_000_000, 0)
	keyA = bytes.Repeat([]byte{0x41}, 32)
	keyB = bytes.Repeat([]byte{0x42}, 32)
	keyC = bytes.Repeat([]byte{0x43}, 32)
)

const source = "urn:example:source"

type fake struct {
	calls int
	run   func(ctx context.Context, source string, body []byte) (Acceptance, error)
}

func (f *fake) Accept(ctx context.Context, s string, b []byte) (Acceptance, error) {
	f.calls++
	if f.run == nil {
		return Acceptance{ID: 7}, nil
	}
	return f.run(ctx, s, b)
}

func event(id, src string) []byte {
	return []byte(`{"specversion":"1.0","source":"` + src + `","id":"` + id + `","type":"example.created"}`)
}

func request(t *testing.T, publisher string, key []byte, id string, ts int64, body []byte) *http.Request {
	t.Helper()
	sig, err := relay.Sign(key, id, ts, body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/v1/publishers/"+publisher+"/events", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/cloudevents+json")
	r.Header.Set("Webhook-Id", id)
	r.Header.Set("Webhook-Timestamp", strconv.FormatInt(ts, 10))
	r.Header.Set("Webhook-Signature", sig)
	return r
}

func setup(t *testing.T, opts Options) (http.Handler, *fake, *fake) {
	t.Helper()
	a, b := &fake{}, &fake{}
	opts.Now = func() time.Time { return now }
	h, err := New([]Publisher{
		{Name: "alpha", Source: source, Keys: [][]byte{keyA, keyC}, Acceptor: a},
		{Name: "beta", Source: "urn:example:beta", Keys: [][]byte{keyB}, Acceptor: b},
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return h, a, b
}

func do(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAcceptPassesExactBytesAndBoundSource(t *testing.T) {
	var seen []string
	h, a, _ := setup(t, Options{Observe: func(p, o string) { seen = append(seen, p+":"+o) }})
	body := event("one", source)
	a.run = func(ctx context.Context, s string, b []byte) (Acceptance, error) {
		if _, ok := ctx.Deadline(); !ok || s != source || !bytes.Equal(b, body) {
			t.Error("store received a changed source, body or unbounded context")
		}
		return Acceptance{ID: 7, Duplicate: a.calls > 1}, nil
	}
	for _, want := range []string{"accepted", "duplicate"} {
		w := do(h, request(t, "alpha", keyA, "one", now.Unix(), body))
		if w.Code != 202 || strings.TrimSpace(w.Body.String()) != `{"status":"`+want+`"}` || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	// Second configured key, as during rotation.
	if w := do(h, request(t, "alpha", keyC, "one", now.Unix(), body)); w.Code != 202 {
		t.Fatal(w.Code)
	}
	if strings.Join(seen, ",") != "alpha:accepted,alpha:duplicate,alpha:duplicate" {
		t.Fatal(seen)
	}
}

func TestUnauthenticatedRequestsAreIndistinguishable(t *testing.T) {
	h, a, b := setup(t, Options{})
	body, ts := event("one", source), now.Unix()
	set := func(name string, values ...string) func(*http.Request) {
		return func(r *http.Request) { r.Header[http.CanonicalHeaderKey(name)] = values }
	}
	for name, tc := range map[string]struct {
		publisher string
		key       []byte
		ts        int64
		change    func(*http.Request)
	}{
		"unknown publisher":        {"nobody", keyA, ts, nil},
		"key of another publisher": {"beta", keyA, ts, nil},
		"unknown key":              {"alpha", bytes.Repeat([]byte{9}, 32), ts, nil},
		"stale":                    {"alpha", keyA, ts - 301, nil},
		"future":                   {"alpha", keyA, ts + 301, nil},
		"missing id":               {"alpha", keyA, ts, set("webhook-id")},
		"changed id":               {"alpha", keyA, ts, set("webhook-id", "two")},
		"repeated id":              {"alpha", keyA, ts, set("webhook-id", "one", "one")},
		"repeated signature":       {"alpha", keyA, ts, set("webhook-signature", "v1,x", "v1,y")},
		"missing timestamp":        {"alpha", keyA, ts, set("webhook-timestamp")},
		"non-canonical timestamp":  {"alpha", keyA, ts, set("webhook-timestamp", "+"+strconv.FormatInt(ts, 10))},
		"changed body":             {"alpha", keyA, ts, func(r *http.Request) { r.Body = http.NoBody }},
	} {
		r := request(t, tc.publisher, tc.key, "one", tc.ts, body)
		if tc.change != nil {
			tc.change(r)
		}
		w := do(h, r)
		if w.Code != 401 || strings.TrimSpace(w.Body.String()) != `{"status":"unauthorized"}` {
			t.Error(name, w.Code, w.Body.String())
		}
	}
	if a.calls+b.calls != 0 {
		t.Fatal("unauthenticated request reached the store")
	}
}

func TestSignedButUnacceptable(t *testing.T) {
	h, a, _ := setup(t, Options{})
	ts := now.Unix()
	for name, tc := range map[string]struct {
		id   string
		body []byte
		code int
	}{
		"source of another publisher": {"one", event("one", "urn:example:beta"), 403},
		"id differs from payload":     {"two", event("one", source), 400},
		"not an event":                {"one", []byte(`{}`), 400},
		"oversize":                    {"one", bytes.Repeat([]byte(" "), MaxBody+1), 413},
	} {
		if w := do(h, request(t, "alpha", keyA, tc.id, ts, tc.body)); w.Code != tc.code {
			t.Error(name, w.Code)
		}
	}
	for _, header := range [][2]string{{"Content-Type", "application/json"}, {"Content-Type", ""},
		{"Content-Type", "application/cloudevents+json; charset=utf-16"}, {"Content-Encoding", "gzip"}} {
		r := request(t, "alpha", keyA, "one", ts, event("one", source))
		r.Header.Set(header[0], header[1])
		if w := do(h, r); w.Code != 415 {
			t.Error(header, w.Code)
		}
	}
	r := request(t, "alpha", keyA, "one", ts, event("one", source))
	r.Method = "GET"
	if w := do(h, r); w.Code != 405 {
		t.Error("method", w.Code)
	}
	if a.calls != 0 {
		t.Fatal("rejected request reached the store")
	}
}

func TestStoreOutcomes(t *testing.T) {
	h, a, _ := setup(t, Options{Timeout: 20 * time.Millisecond})
	for _, tc := range []struct {
		err  error
		code int
	}{{ErrDenied, 403}, {ErrInvalid, 400}, {ErrConflict, 409}, {ErrQuota, 429}, {errors.New("internal detail"), 503}} {
		a.run = func(context.Context, string, []byte) (Acceptance, error) { return Acceptance{}, tc.err }
		w := do(h, request(t, "alpha", keyA, "one", now.Unix(), event("one", source)))
		if w.Code != tc.code || strings.Contains(w.Body.String(), "internal detail") {
			t.Error(tc.err, w.Code, w.Body.String())
		}
	}
	a.run = func(ctx context.Context, _ string, _ []byte) (Acceptance, error) {
		<-ctx.Done()
		return Acceptance{}, ctx.Err()
	}
	w := do(h, request(t, "alpha", keyA, "one", now.Unix(), event("one", source)))
	if w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Error("timeout", w.Code)
	}
}

func TestRateLimitAppliesAfterAuthentication(t *testing.T) {
	asked, store := 0, &fake{}
	h, err := New([]Publisher{{Name: "alpha", Source: source, Keys: [][]byte{keyA}, Acceptor: store,
		Allow: func() bool { asked++; return asked == 1 }}}, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if w := do(h, request(t, "alpha", keyB, "one", now.Unix(), event("one", source))); w.Code != 401 || asked != 0 {
		t.Error("unauthenticated request used the allowance", w.Code, asked)
	}
	for _, code := range []int{202, 429} {
		if w := do(h, request(t, "alpha", keyA, "one", now.Unix(), event("one", source))); w.Code != code {
			t.Error(w.Code, code)
		}
	}
	if store.calls != 1 {
		t.Error("limited request reached the store")
	}
}

func TestOnePublisherCannotStarveAnother(t *testing.T) {
	h, a, _ := setup(t, Options{MaxInFlight: 1})
	entered, release := make(chan struct{}), make(chan struct{})
	a.run = func(context.Context, string, []byte) (Acceptance, error) {
		close(entered)
		<-release
		return Acceptance{}, nil
	}
	first := request(t, "alpha", keyA, "one", now.Unix(), event("one", source))
	done := make(chan int)
	go func() { done <- do(h, first).Code }()
	<-entered
	if w := do(h, request(t, "alpha", keyA, "two", now.Unix(), event("two", source))); w.Code != 503 {
		t.Error("limit not applied", w.Code)
	}
	if w := do(h, request(t, "beta", keyB, "one", now.Unix(), event("one", "urn:example:beta"))); w.Code != 202 {
		t.Error("other publisher blocked", w.Code)
	}
	close(release)
	if code := <-done; code != 202 {
		t.Error(code)
	}
}

type stalled struct{ stop chan struct{} }

func (s stalled) Read([]byte) (int, error) { <-s.stop; return 0, errors.New("stopped") }

func TestStalledBodyIsCutOff(t *testing.T) {
	h, a, _ := setup(t, Options{Timeout: 50 * time.Millisecond})
	server := httptest.NewServer(h)
	defer server.Close()
	body := stalled{make(chan struct{})}
	defer close(body.stop)
	r, err := http.NewRequest("POST", server.URL+"/v1/publishers/alpha/events", body)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/cloudevents+json")
	start := time.Now()
	resp, err := server.Client().Do(r)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Error(resp.StatusCode)
		}
	}
	if time.Since(start) > 3*time.Second || a.calls != 0 {
		t.Error("stalled body was not bounded")
	}
}

func TestConfigurationIsRejected(t *testing.T) {
	ok := func() Publisher {
		return Publisher{Name: "alpha", Source: source, Keys: [][]byte{keyA}, Acceptor: &fake{}}
	}
	change := func(f func(*Publisher)) []Publisher { p := ok(); f(&p); return []Publisher{p} }
	other := ok()
	other.Name = "beta"
	for name, list := range map[string][]Publisher{
		"empty":       nil,
		"name":        change(func(p *Publisher) { p.Name = "../x" }),
		"source":      change(func(p *Publisher) { p.Source = "" }),
		"no store":    change(func(p *Publisher) { p.Acceptor = nil }),
		"no key":      change(func(p *Publisher) { p.Keys = nil }),
		"weak key":    change(func(p *Publisher) { p.Keys = [][]byte{[]byte("short")} }),
		"same name":   {ok(), ok()},
		"shared key":  {ok(), other},
		"repeat keys": change(func(p *Publisher) { p.Keys = [][]byte{keyA, keyA} }),
	} {
		if _, err := New(list, Options{}); err == nil {
			t.Error("accepted", name)
		}
	}
	for _, o := range []Options{{Tolerance: time.Hour}, {Timeout: -1}, {Timeout: time.Hour}, {MaxInFlight: -1}} {
		if _, err := New([]Publisher{ok()}, o); err == nil {
			t.Error("accepted", o.Tolerance, o.Timeout, o.MaxInFlight)
		}
	}
	// Later changes to the caller's key slice must not alter verification.
	mine := append([]byte(nil), keyA...)
	h, err := New([]Publisher{{Name: "alpha", Source: source, Keys: [][]byte{mine}, Acceptor: &fake{}}},
		Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	mine[0] = 0
	if w := do(h, request(t, "alpha", keyA, "one", now.Unix(), event("one", source))); w.Code != 202 {
		t.Error("key aliasing", w.Code)
	}
}
