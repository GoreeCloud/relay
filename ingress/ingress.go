// Package ingress accepts signed structured events over HTTP and hands them to
// durable storage. It opens no listener, holds no credentials of its own and
// does not evaluate GoreeCloud Identity or consent.
package ingress

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/GoreeCloud/relay"
)

// MaxBody matches the storage boundary, which is lower than relay.MaxBody.
const MaxBody = 64 << 10

// Errors an Acceptor returns for a decided outcome. Any other error means the
// result is unknown or the store is unavailable, and the sender may retry.
var (
	ErrDenied   = errors.New("publisher denied")
	ErrInvalid  = errors.New("event rejected by store")
	ErrConflict = errors.New("event identity conflict")
	ErrQuota    = errors.New("source quota exhausted")
)

// Acceptance reports a committed event. Duplicate means identical bytes were
// already stored under the same source and ID.
type Acceptance struct {
	ID        int64
	Duplicate bool
}

// Acceptor commits an event before returning nil. Implementations derive scope
// from their own credentials, so each publisher needs its own Acceptor.
type Acceptor interface {
	Accept(ctx context.Context, source string, body []byte) (Acceptance, error)
}

// Publisher binds a path name and signing keys to exactly one event source.
type Publisher struct {
	Name     string
	Source   string
	Keys     [][]byte // decoded secret bytes; more than one only while rotating
	Acceptor Acceptor
	// Allow is an optional rate limit. It is asked only after authentication, so
	// a stranger cannot use up a publisher's allowance.
	Allow func() bool
}

// Options holds limits. Zero values select the defaults.
type Options struct {
	Tolerance   time.Duration // signature age; default and maximum 5 minutes
	Timeout     time.Duration // body read, and separately the store call; default 5 seconds
	MaxInFlight int           // concurrent store calls per publisher; default 8
	Now         func() time.Time
	// Observe receives the configured publisher name (empty when unknown) and
	// the outcome code. It never receives payloads, IDs, headers or keys.
	Observe func(publisher, outcome string)
}

type entry struct {
	Publisher
	slots chan struct{}
}

type handler struct {
	publishers map[string]*entry
	decoy      [][]byte
	opts       Options
}

// New validates the configuration and returns a handler for
// POST /v1/publishers/{publisher}/events.
func New(publishers []Publisher, opts Options) (http.Handler, error) {
	if opts.Tolerance == 0 {
		opts.Tolerance = 5 * time.Minute
	}
	if opts.Timeout == 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.MaxInFlight == 0 {
		opts.MaxInFlight = 8
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Observe == nil {
		opts.Observe = func(string, string) {}
	}
	if opts.Tolerance < time.Second || opts.Tolerance > 5*time.Minute ||
		opts.Timeout < 0 || opts.Timeout > time.Minute || opts.MaxInFlight < 1 || opts.MaxInFlight > 1024 {
		return nil, errors.New("ingress: limits out of range")
	}
	if len(publishers) == 0 {
		return nil, errors.New("ingress: no publishers")
	}
	h := &handler{publishers: map[string]*entry{}, opts: opts}
	seen := map[string]bool{}
	for i, p := range publishers {
		if !validName(p.Name) || p.Source == "" || p.Acceptor == nil || len(p.Keys) == 0 || len(p.Keys) > 4 {
			return nil, fmt.Errorf("ingress: publisher %d is incomplete", i)
		}
		if h.publishers[p.Name] != nil {
			return nil, fmt.Errorf("ingress: publisher %d repeats a name", i)
		}
		keys := make([][]byte, len(p.Keys))
		for n, key := range p.Keys {
			// The signature does not cover the path, so a key shared by two
			// publishers would let one request be replayed as the other.
			if len(key) < 24 || len(key) > 64 || seen[string(key)] {
				return nil, fmt.Errorf("ingress: publisher %d has a weak, oversized or reused key", i)
			}
			seen[string(key)] = true
			keys[n] = append([]byte(nil), key...)
		}
		p.Keys = keys
		h.publishers[p.Name] = &entry{Publisher: p, slots: make(chan struct{}, opts.MaxInFlight)}
	}
	decoy := make([]byte, 32)
	if _, err := rand.Read(decoy); err != nil {
		return nil, err
	}
	h.decoy = [][]byte{decoy}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/publishers/{publisher}/events", h.accept)
	return mux, nil
}

func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

func (h *handler) accept(w http.ResponseWriter, r *http.Request) {
	name := ""
	p := h.publishers[r.PathValue("publisher")]
	if p != nil {
		name = p.Name
	}
	reply := func(status int, outcome string) {
		h.opts.Observe(name, outcome)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "5")
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": outcome})
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	charset, hasCharset := params["charset"]
	if err != nil || media != "application/cloudevents+json" || r.Header.Get("Content-Encoding") != "" ||
		(hasCharset && !strings.EqualFold(charset, "utf-8")) {
		reply(http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	// Not every ResponseWriter supports deadlines; the server's own ReadTimeout
	// remains the outer bound.
	deadline := http.NewResponseController(w)
	_ = deadline.SetReadDeadline(time.Now().Add(h.opts.Timeout))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			reply(http.StatusRequestEntityTooLarge, "too_large")
		} else {
			reply(http.StatusBadRequest, "unreadable")
		}
		return
	}
	_ = deadline.SetReadDeadline(time.Time{})

	// An unknown publisher gets the same answer as a bad signature and still
	// computes one, so names are not disclosed by the response.
	keys := h.decoy
	if p != nil {
		keys = p.Keys
	}
	id, idOK := single(r.Header, "Webhook-Id")
	stamp, stampOK := single(r.Header, "Webhook-Timestamp")
	signature, signatureOK := single(r.Header, "Webhook-Signature")
	ts, err := strconv.ParseInt(stamp, 10, 64)
	canonical := err == nil && strconv.FormatInt(ts, 10) == stamp
	verified := relay.Verify(keys, id, ts, body, signature, h.opts.Now(), h.opts.Tolerance) == nil
	if p == nil || !idOK || !stampOK || !signatureOK || !canonical || !verified {
		reply(http.StatusUnauthorized, "unauthorized")
		return
	}

	key, err := relay.ValidateEvent(body)
	if err != nil || key.ID != id {
		reply(http.StatusBadRequest, "invalid_event")
		return
	}
	if key.Source != p.Source {
		reply(http.StatusForbidden, "source_denied")
		return
	}
	if p.Allow != nil && !p.Allow() {
		w.Header().Set("Retry-After", "1")
		reply(http.StatusTooManyRequests, "rate_limited")
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		reply(http.StatusServiceUnavailable, "busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.opts.Timeout)
	defer cancel()
	result, err := p.Acceptor.Accept(ctx, p.Source, body)
	switch {
	case err == nil && result.Duplicate:
		reply(http.StatusAccepted, "duplicate")
	case err == nil:
		reply(http.StatusAccepted, "accepted")
	case errors.Is(err, ErrDenied):
		reply(http.StatusForbidden, "source_denied")
	case errors.Is(err, ErrInvalid):
		reply(http.StatusBadRequest, "invalid_event")
	case errors.Is(err, ErrConflict):
		reply(http.StatusConflict, "identity_conflict")
	case errors.Is(err, ErrQuota):
		reply(http.StatusTooManyRequests, "quota_exhausted")
	default:
		reply(http.StatusServiceUnavailable, "unavailable")
	}
}

func single(h http.Header, name string) (string, bool) {
	v := h.Values(name)
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}
