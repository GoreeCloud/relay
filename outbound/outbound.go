// Package outbound sends claimed deliveries to subscriber endpoints over HTTPS.
// It decides nothing about consent: the queue releases content only while a
// subscription permits it.
package outbound

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/GoreeCloud/relay"
)

// Claim is a lease on one delivery. It carries no event content.
type Claim struct {
	ID, Generation int64
	Attempt        int
	Subscriber     string
}

// Content is released immediately before sending.
type Content struct {
	Source, EventID string
	Endpoint        string
	Body            []byte
	Remaining       time.Duration // of the lease
}

// MessageID is the Webhook-Id sent for an event. Event IDs are unique only within
// their source, while receivers deduplicate by this header alone, so it covers
// both. It is the same for every attempt.
func MessageID(source, id string) string {
	sum := sha256.Sum256([]byte(source + "\x00" + id)) // neither part can contain NUL
	return "evt_" + hex.EncodeToString(sum[:20])
}

// Outcome of one attempt. Accepted means the endpoint acknowledged receipt, not
// that it processed the event.
type Outcome string

const (
	Accepted Outcome = "accepted"
	Retry    Outcome = "retry"
	Rejected Outcome = "rejected"
)

// Queue is the storage boundary; see package pgstore.
type Queue interface {
	Claim(ctx context.Context, lease time.Duration) (Claim, bool, error)
	// Prepare reports false when the lease or the permission is gone.
	Prepare(ctx context.Context, c Claim) (Content, bool, error)
	Finish(ctx context.Context, c Claim, o Outcome, retry time.Duration) error
	Reap(ctx context.Context) (int, error)
}

// Target is operator configuration for one subscriber. It is kept out of the
// database so that a changed subscription row cannot open the private network.
type Target struct {
	Keys    [][]byte       // each signs every request; more than one only while rotating
	Private []netip.Prefix // private networks this subscriber may use; default none
	Ports   []uint16       // default 443
	Roots   *x509.CertPool // default system roots
}

// Options holds limits. Zero values select the defaults.
type Options struct {
	Lease     time.Duration // default 60 seconds
	Timeout   time.Duration // whole request; default 15 seconds, at most half the lease
	BaseDelay time.Duration // first retry; default 5 seconds
	MaxDelay  time.Duration // default and maximum 1 hour
	Now       func() time.Time
	// Observe receives the subscriber name, the outcome and a fixed reason code.
	// It never receives endpoints, payloads, event IDs or keys.
	Observe func(subscriber string, o Outcome, reason string)
}

// Fixed by the schema. With the default delays, attempts span one to two and a
// half hours, enough for a subscriber to restart or be updated.
const maxAttempts = 12

type target struct {
	keys   [][]byte
	client *http.Client
}

// Worker sends one delivery at a time. Call Run from several goroutines for
// more; they share connections.
type Worker struct {
	queue   Queue
	targets map[string]target
	opts    Options
}

// New validates the configuration.
func New(q Queue, targets map[string]Target, opts Options) (*Worker, error) {
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&opts.Lease, time.Minute)
	def(&opts.Timeout, 15*time.Second)
	def(&opts.BaseDelay, 5*time.Second)
	def(&opts.MaxDelay, time.Hour)
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Observe == nil {
		opts.Observe = func(string, Outcome, string) {}
	}
	if q == nil || opts.Lease < time.Second || opts.Lease > 5*time.Minute || opts.Timeout <= 0 || opts.Timeout > opts.Lease/2 ||
		opts.BaseDelay < time.Second || opts.MaxDelay < opts.BaseDelay || opts.MaxDelay > time.Hour {
		return nil, errors.New("outbound: missing queue or limits out of range")
	}
	w := &Worker{queue: q, targets: map[string]target{}, opts: opts}
	for name, t := range targets {
		if len(t.Keys) == 0 || len(t.Keys) > 4 {
			return nil, fmt.Errorf("outbound: subscriber %q needs 1 to 4 keys", name)
		}
		keys := make([][]byte, len(t.Keys))
		for i, k := range t.Keys {
			if len(k) < 24 || len(k) > 64 {
				return nil, fmt.Errorf("outbound: subscriber %q has a weak or oversized key", name)
			}
			keys[i] = append([]byte(nil), k...)
		}
		if err := checkPrivate(t.Private); err != nil {
			return nil, err
		}
		ports := append([]uint16(nil), t.Ports...)
		if len(ports) == 0 {
			ports = []uint16{443}
		}
		dialer := &net.Dialer{Timeout: 5 * time.Second,
			Control: guard(append([]netip.Prefix(nil), t.Private...), ports)}
		w.targets[name] = target{keys, &http.Client{
			// Redirects would bypass the approved destination.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				Proxy:                  nil, // a proxy would hide the real destination from the guard
				DialContext:            dialer.DialContext,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: t.Roots},
				TLSHandshakeTimeout:    5 * time.Second,
				MaxResponseHeaderBytes: 16 << 10,
				MaxConnsPerHost:        8,
				IdleConnTimeout:        30 * time.Second,
				DisableCompression:     true,
			},
		}}
	}
	return w, nil
}

// RunOnce handles at most one delivery and reports whether there was one. Once a
// delivery is claimed it is finished even if ctx ends, bounded by Timeout, because
// abandoning a request in progress would cause a needless repeat.
func (w *Worker) RunOnce(ctx context.Context) (bool, error) {
	c, ok, err := w.queue.Claim(ctx, w.opts.Lease)
	if err != nil || !ok {
		return false, err
	}
	work, done := context.WithTimeout(context.WithoutCancel(ctx), w.opts.Lease)
	defer done()
	outcome, reason, wait := w.attempt(work, c)
	delay := w.delay(c.Attempt, wait)
	w.opts.Observe(c.Subscriber, outcome, reason)
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return true, w.queue.Finish(finish, c, outcome, delay)
}

func (w *Worker) attempt(ctx context.Context, c Claim) (Outcome, string, time.Duration) {
	t, ok := w.targets[c.Subscriber]
	if !ok {
		return Retry, "not_configured", 0 // checked first, so content is never released for it
	}
	content, ok, err := w.queue.Prepare(ctx, c)
	if err != nil {
		return Retry, "store_unavailable", 0
	}
	if !ok {
		return Retry, "not_permitted", 0 // the store closes it as withdrawn
	}
	u, err := url.Parse(content.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return Rejected, "bad_endpoint", 0
	}
	// Leave time to record the result before the lease ends.
	limit := min(w.opts.Timeout, content.Remaining/2)
	if limit < 100*time.Millisecond {
		return Retry, "lease_too_short", 0
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	message := MessageID(content.Source, content.EventID)
	ts := w.opts.Now().Unix()
	signatures := make([]string, len(t.keys))
	for i, key := range t.keys {
		if signatures[i], err = relay.Sign(key, message, ts, content.Body); err != nil {
			return Rejected, "unsignable", 0
		}
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(content.Body))
	if err != nil {
		return Rejected, "bad_endpoint", 0
	}
	r.Header.Set("Content-Type", "application/cloudevents+json")
	r.Header.Set("User-Agent", "GoreeCloud-Relay")
	r.Header.Set("Webhook-Id", message)
	r.Header.Set("Webhook-Timestamp", strconv.FormatInt(ts, 10))
	r.Header.Set("Webhook-Signature", strings.Join(signatures, " "))
	resp, err := t.client.Do(r)
	if errors.Is(err, errDestination) {
		return Rejected, "destination_denied", 0
	}
	if err != nil {
		return Retry, "unreachable", 0
	}
	defer resp.Body.Close()
	// The response body is untrusted and unused; read a little so the connection
	// can be reused.
	_, _ = io.CopyN(io.Discard, resp.Body, 4<<10)
	return classify(resp)
}

func classify(resp *http.Response) (Outcome, string, time.Duration) {
	switch code := resp.StatusCode; {
	case code >= 200 && code < 300:
		return Accepted, "acknowledged", 0
	case code == http.StatusRequestTimeout, code == http.StatusTooEarly, code == http.StatusTooManyRequests, code >= 500:
		var wait time.Duration
		if s, err := strconv.ParseUint(resp.Header.Get("Retry-After"), 10, 16); err == nil {
			wait = time.Duration(s) * time.Second
		}
		return Retry, "temporary_failure", wait
	case code >= 300 && code < 400:
		return Rejected, "redirect_refused", 0
	default:
		return Rejected, "refused", 0
	}
}

// delay spreads retries over the upper half of the exponential step, and honors
// a longer wait requested by the endpoint up to MaxDelay.
func (w *Worker) delay(attempt int, wait time.Duration) time.Duration {
	d, ok := relay.RetryDelay(attempt, maxAttempts, w.opts.BaseDelay, w.opts.MaxDelay)
	if !ok {
		return w.opts.BaseDelay // last attempt; the store closes it
	}
	d = d/2 + rand.N(d/2+1)
	return max(time.Second, min(w.opts.MaxDelay, max(d, wait)))
}

// Run sends until ctx ends, waiting idle between empty polls and after errors,
// and closes undeliverable work about once a minute. A nil report ignores errors.
func (w *Worker) Run(ctx context.Context, idle time.Duration, report func(error)) {
	if idle < 100*time.Millisecond {
		idle = 100 * time.Millisecond
	}
	if report == nil {
		report = func(error) {}
	}
	var reaped time.Time
	for ctx.Err() == nil {
		if time.Since(reaped) >= time.Minute {
			for range 50 { // a withdrawal can close many at once
				n, err := w.queue.Reap(ctx)
				if err != nil && ctx.Err() == nil {
					report(err)
				}
				if err != nil || n < 100 {
					break
				}
			}
			reaped = time.Now()
		}
		worked, err := w.RunOnce(ctx)
		if err != nil && ctx.Err() == nil {
			report(err)
		}
		if worked && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(idle):
		}
	}
}
