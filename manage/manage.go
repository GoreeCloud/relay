// Package manage provides two separate HTTP APIs: one for operators, who arrange
// subscriptions, and one for the people concerned, who alone can consent. Neither
// opens a listener or authenticates anyone by itself.
package manage

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"
)

// Errors a store returns for a decided outcome. Anything else is reported as
// unavailable without detail.
var (
	ErrDenied   = errors.New("denied")
	ErrNotFound = errors.New("not found")
	ErrChanged  = errors.New("changed since it was read")
	ErrExists   = errors.New("already exists")
	ErrLimit    = errors.New("limit reached")
	ErrInvalid  = errors.New("invalid value")
	// ErrUndescribed: nobody can agree to a connection without a description.
	ErrUndescribed = errors.New("not described")
)

// Actor is who the request comes from, as established by the Authenticator and
// never by the request's own content. Subject is the person who signed in.
type Actor struct{ Tenant, Subject string }

// Authenticator identifies the caller or returns an error. ErrUnavailable means
// that it could not decide, ErrDenied that a known caller may not use this API, and
// a Refusal what is missing. Any other error means that the caller is refused.
type Authenticator func(*http.Request) (Actor, error)

// ErrUnavailable is returned by an Authenticator that cannot reach its source.
var ErrUnavailable = errors.New("authentication unavailable")

// Refusal tells the caller's app what is missing, in the terms of RFC 6750 and
// RFC 9470. Set one field.
type Refusal struct {
	Scope  string        // the permission the token lacks
	MaxAge time.Duration // the person must have signed in within this time
}

func (r *Refusal) Error() string { return "refused: more is needed" }

func (r *Refusal) answer() (challenge string, code int, text string) {
	if r.Scope != "" {
		return `Bearer error="insufficient_scope", scope="` + r.Scope + `"`, http.StatusForbidden, "denied"
	}
	return `Bearer error="insufficient_user_authentication", max_age=` + strconv.Itoa(int(r.MaxAge.Seconds())), http.StatusUnauthorized, "sign_in_again"
}

// Notice is what a person reads before they decide, in plain words.
type Notice struct {
	App       string `json:"app"`        // who sends, such as Photos
	Place     string `json:"place"`      // who receives, such as Living room frame
	PlaceKind string `json:"place_kind"` // display, frame, light, chime, phone, computer or service
	What      string `json:"what"`
	When      string `json:"when"`
	Kept      string `json:"kept"` // how long the place keeps it
}

// Subscription is the operator's view.
type Subscription struct {
	ID          int64    `json:"id"`
	Source      string   `json:"source"`
	Subscriber  string   `json:"subscriber"`
	Subject     string   `json:"subject"`
	EventTypes  []string `json:"event_types"`
	Endpoint    string   `json:"endpoint"`
	MaxInFlight int      `json:"max_in_flight"`
	Enabled     bool     `json:"enabled"`
	Consent     bool     `json:"consent"`
	Revision    int64    `json:"revision"`
	Notice      Notice   `json:"notice"`
}

// Change is one entry of the operator's history.
type Change struct {
	ID             int64     `json:"id"`
	At             time.Time `json:"at"`
	SubscriptionID int64     `json:"subscription_id"`
	Action         string    `json:"action"`
	Source         string    `json:"source"`
	Subscriber     string    `json:"subscriber"`
	Subject        string    `json:"subject"`
	EventTypes     []string  `json:"event_types"`
	Endpoint       string    `json:"endpoint"`
	Enabled        bool      `json:"enabled"`
	Consent        bool      `json:"consent"`
	Revision       int64     `json:"revision"`
	By             string    `json:"by"`
	Event          string    `json:"event"`
	Notice         Notice    `json:"notice"`
}

// Connection is what one person can decide about. Destination is a host name.
type Connection struct {
	ID          int64    `json:"id"`
	Source      string   `json:"source"`
	Subscriber  string   `json:"subscriber"`
	EventTypes  []string `json:"event_types"`
	Destination string   `json:"destination"`
	Enabled     bool     `json:"enabled"`
	Consent     bool     `json:"consent"`
	Revision    int64    `json:"revision"`
	Notice      Notice   `json:"notice"`
	KeptHours   int      `json:"kept_hours"` // how long Relay itself keeps a copy, at most
	// The latest event other than a pause, and when it was.
	LastEvent string    `json:"last_event"`
	LastAt    time.Time `json:"last_at"`
}

// PersonalChange is one entry of a person's own history. Event is requested,
// allowed or withdrawn (by the person), changed, paused, resumed, turned_on or
// turned_off (by an administrator), or removed.
type PersonalChange struct {
	ID          int64     `json:"id"`
	Connection  int64     `json:"connection_id"`
	Event       string    `json:"event"`
	Notice      Notice    `json:"notice"`
	At          time.Time `json:"at"`
	Action      string    `json:"action"`
	Source      string    `json:"source"`
	Subscriber  string    `json:"subscriber"`
	EventTypes  []string  `json:"event_types"`
	Destination string    `json:"destination"`
	Enabled     bool      `json:"enabled"`
	Consent     bool      `json:"consent"`
}

// Decision is the state after a choice.
type Decision struct {
	Consent  bool  `json:"consent"`
	Revision int64 `json:"revision"`
	Changed  bool  `json:"changed"`
}

// OperatorStore is implemented by pgstore.Operator.
type OperatorStore interface {
	Subscriptions(ctx context.Context, a Actor, after int64, limit int) ([]Subscription, error)
	Create(ctx context.Context, a Actor, s Subscription) (id, revision int64, err error)
	Update(ctx context.Context, a Actor, s Subscription) (revision int64, consent bool, err error)
	Enable(ctx context.Context, a Actor, id int64, enabled bool) (revision int64, err error)
	Remove(ctx context.Context, a Actor, id int64) error
	History(ctx context.Context, a Actor, before int64, limit int) ([]Change, error)
}

// ConsentStore is implemented by pgstore.Consent.
type ConsentStore interface {
	Connections(ctx context.Context, a Actor, after int64, limit int) ([]Connection, error)
	Decide(ctx context.Context, a Actor, id int64, consent bool, revision int64) (Decision, error)
	WithdrawAll(ctx context.Context, a Actor) (int, error)
	Decisions(ctx context.Context, a Actor, before int64, limit int) ([]PersonalChange, error)
}

const (
	maxBody = 32 << 10
	timeout = 5 * time.Second
)

type page struct {
	Items any    `json:"items"`
	Next  *int64 `json:"next"` // null at the end
}

type status struct {
	Status string `json:"status"`
}

type api struct {
	mux          *http.ServeMux
	authenticate Authenticator
	person       bool
}

func newAPI(a Authenticator, person bool) (*api, error) {
	if a == nil {
		return nil, errors.New("manage: an authenticator is required")
	}
	return &api{http.NewServeMux(), a, person}, nil
}

// handle authenticates before anything else is read.
func (a *api) handle(pattern string, f func(context.Context, Actor, *http.Request) (int, any, error)) {
	a.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		code, body := http.StatusOK, any(nil)
		actor, err := a.authenticate(r)
		var refusal *Refusal
		switch {
		case errors.Is(err, ErrUnavailable) || errors.Is(err, ErrDenied):
			code, body = failure(err)
		case errors.As(err, &refusal):
			challenge, n, text := refusal.answer()
			w.Header().Set("WWW-Authenticate", challenge)
			code, body = n, status{text}
		case err != nil || actor.Tenant == "" || (a.person && actor.Subject == ""):
			challenge := "Bearer"
			if r.Header.Get("Authorization") != "" {
				challenge = `Bearer error="invalid_token"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
			code, body = http.StatusUnauthorized, status{"unauthorized"}
		default:
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			if code, body, err = f(ctx, actor, r); err != nil {
				code, body = failure(err)
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if code == http.StatusNoContent {
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	})
}

func failure(err error) (int, any) {
	for _, f := range []struct {
		err  error
		code int
		text string
	}{{ErrDenied, 403, "denied"}, {ErrNotFound, 404, "not_found"}, {ErrChanged, 409, "changed"},
		{ErrExists, 409, "exists"}, {ErrLimit, 409, "limit_reached"}, {ErrInvalid, 400, "invalid"},
		{ErrUndescribed, 409, "not_described"}} {
		if errors.Is(err, f.err) {
			return f.code, status{f.text}
		}
	}
	return http.StatusServiceUnavailable, status{"unavailable"}
}

// read accepts exactly one JSON object with known fields. Requiring a JSON content
// type also keeps other websites' forms from reaching these handlers.
func read(r *http.Request, into any) error {
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		return ErrInvalid
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(into) != nil {
		return ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrInvalid
	}
	return nil
}

func id(r *http.Request) (int64, error) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n < 1 {
		return 0, ErrNotFound
	}
	return n, nil
}

// paging reads the cursor named key and the limit (1 to 100, default 50).
func paging(r *http.Request, key string) (cursor int64, limit int, err error) {
	limit = 50
	q := r.URL.Query()
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > 100 {
			return 0, 0, ErrInvalid
		}
	}
	if v := q.Get(key); v != "" {
		if cursor, err = strconv.ParseInt(v, 10, 64); err != nil || cursor < 1 {
			return 0, 0, ErrInvalid
		}
	}
	return cursor, limit, nil
}

func paged[T any](items []T, limit int, key func(T) int64) page {
	p := page{Items: items}
	if items == nil {
		p.Items = []T{}
	}
	if len(items) == limit {
		next := key(items[len(items)-1])
		p.Next = &next
	}
	return p
}

// NewOperator returns the operator API. It has no way to turn consent on.
func NewOperator(auth Authenticator, store OperatorStore) (http.Handler, error) {
	a, err := newAPI(auth, false)
	if err != nil || store == nil {
		return nil, errors.Join(err, missing(store == nil))
	}
	type settings struct {
		Subject     string   `json:"subject"`
		EventTypes  []string `json:"event_types"`
		Endpoint    string   `json:"endpoint"`
		MaxInFlight int      `json:"max_in_flight"`
		Notice      Notice   `json:"notice"`
	}
	a.handle("GET /v1/subscriptions", func(ctx context.Context, who Actor, r *http.Request) (int, any, error) {
		after, limit, err := paging(r, "after")
		if err != nil {
			return 0, nil, err
		}
		list, err := store.Subscriptions(ctx, who, after, limit)
		return 200, paged(list, limit, func(s Subscription) int64 { return s.ID }), err
	})
	a.handle("POST /v1/subscriptions", func(ctx context.Context, who Actor, r *http.Request) (int, any, error) {
		in := struct {
			Source     string `json:"source"`
			Subscriber string `json:"subscriber"`
			settings
		}{settings: settings{MaxInFlight: 4}}
		if err := read(r, &in); err != nil {
			return 0, nil, err
		}
		n, revision, err := store.Create(ctx, who, Subscription{Source: in.Source, Subscriber: in.Subscriber,
			Subject: in.Subject, EventTypes: in.EventTypes, Endpoint: in.Endpoint, MaxInFlight: in.MaxInFlight, Notice: in.Notice})
		return 201, map[string]int64{"id": n, "revision": revision}, err
	})
	a.handle("PUT /v1/subscriptions/{id}", func(ctx context.Context, who Actor, r *http.Request) (int, any, error) {
		n, err := id(r)
		if err != nil {
			return 0, nil, err
		}
		var in struct {
			Revision int64 `json:"revision"`
			settings
		}
		if err = read(r, &in); err != nil {
			return 0, nil, err
		}
		revision, consent, err := store.Update(ctx, who, Subscription{ID: n, Revision: in.Revision,
			Subject: in.Subject, EventTypes: in.EventTypes, Endpoint: in.Endpoint, MaxInFlight: in.MaxInFlight, Notice: in.Notice})
		return 200, map[string]any{"revision": revision, "consent": consent}, err
	})
	a.handle("PUT /v1/subscriptions/{id}/enabled", func(ctx context.Context, who Actor, r *http.Request) (int, any, error) {
		n, err := id(r)
		if err != nil {
			return 0, nil, err
		}
		var in struct {
			Enabled *bool `json:"enabled"`
		}
		if err = read(r, &in); err != nil {
			return 0, nil, err
		}
		if in.Enabled == nil {
			return 0, nil, ErrInvalid
		}
		revision, err := store.Enable(ctx, who, n, *in.Enabled)
		return 200, map[string]any{"enabled": *in.Enabled, "revision": revision}, err
	})
	a.handle("DELETE /v1/subscriptions/{id}", func(ctx context.Context, who Actor, r *http.Request) (int, any, error) {
		n, err := id(r)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, store.Remove(ctx, who, n)
	})
	a.handle("GET /v1/subscription-history", func(ctx context.Context, who Actor, r *http.Request) (int, any, error) {
		before, limit, err := paging(r, "before")
		if err != nil {
			return 0, nil, err
		}
		list, err := store.History(ctx, who, before, limit)
		return 200, paged(list, limit, func(c Change) int64 { return c.ID }), err
	})
	return a.mux, nil
}

// NewConsent returns the API for the people concerned.
func NewConsent(auth Authenticator, store ConsentStore) (http.Handler, error) {
	a, err := newAPI(auth, true)
	if err != nil || store == nil {
		return nil, errors.Join(err, missing(store == nil))
	}
	a.handle("GET /v1/consents", func(ctx context.Context, who Actor, r *http.Request) (int, any, error) {
		after, limit, err := paging(r, "after")
		if err != nil {
			return 0, nil, err
		}
		list, err := store.Connections(ctx, who, after, limit)
		return 200, paged(list, limit, func(c Connection) int64 { return c.ID }), err
	})
	a.handle("PUT /v1/consents/{id}", func(ctx context.Context, who Actor, r *http.Request) (int, any, error) {
		n, err := id(r)
		if err != nil {
			return 0, nil, err
		}
		var in struct {
			Consent  *bool `json:"consent"`
			Revision int64 `json:"revision"` // required to grant
		}
		if err = read(r, &in); err != nil {
			return 0, nil, err
		}
		if in.Consent == nil || (*in.Consent && in.Revision < 1) {
			return 0, nil, ErrInvalid
		}
		d, err := store.Decide(ctx, who, n, *in.Consent, in.Revision)
		return 200, d, err
	})
	a.handle("DELETE /v1/consents", func(ctx context.Context, who Actor, _ *http.Request) (int, any, error) {
		n, err := store.WithdrawAll(ctx, who)
		return 200, map[string]int{"withdrawn": n}, err
	})
	a.handle("GET /v1/consent-history", func(ctx context.Context, who Actor, r *http.Request) (int, any, error) {
		before, limit, err := paging(r, "before")
		if err != nil {
			return 0, nil, err
		}
		list, err := store.Decisions(ctx, who, before, limit)
		return 200, paged(list, limit, func(c PersonalChange) int64 { return c.ID }), err
	})
	return a.mux, nil
}

func missing(yes bool) error {
	if yes {
		return errors.New("manage: a store is required")
	}
	return nil
}
