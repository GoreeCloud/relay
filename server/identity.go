package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
	"github.com/GoreeCloud/relay/manage"
)

// The two APIs have separate service names at Identity, so a token for one is
// never accepted by the other.
const (
	consentService   = "relay-api"
	consentScope     = "relay.consents"
	operatorService  = "relayadmin-api"
	operatorScope    = "relayadmin.connections"
	operatorSignIn   = 5 * time.Minute // the oldest sign-in accepted for a change
	identityDeadline = 10 * time.Second
	identityBackoff  = 5 * time.Second
)

type identityConfig struct {
	Issuer  string   `json:"issuer"`   // one Identity Space
	KeyFile string   `json:"key_file"` // this API's own P-256 key
	CAFile  string   `json:"ca_file"`  // default: system roots
	Apps    []string `json:"apps"`     // client IDs that people may use
}

var errRefused = errors.New("sign-in refused")

// identity checks GoreeCloud Identity tokens for one API. It connects when first
// needed, so Relay starts and keeps moving events while Identity is down.
type identity struct {
	config   accesstoken.Config
	scope    string
	log      *slog.Logger
	gate     chan struct{} // guards the fields below; waiting ends with the request
	verifier *accesstoken.Verifier
	failed   time.Time
}

func (c *config) identity(what, service, scope string, in identityConfig, log *slog.Logger) (*identity, error) {
	fail := func(err error) (*identity, error) { return nil, fmt.Errorf("%s: identity: %w", what, err) }
	key, err := accesstoken.LoadClientKey(c.path(in.KeyFile))
	if err != nil {
		return fail(fmt.Errorf("%s: needs a P-256 key in a regular file that only its owner can read (0400)", c.path(in.KeyFile)))
	}
	roots, err := c.roots(in.CAFile)
	if err != nil {
		return fail(err)
	}
	apps := map[string]accesstoken.CallerType{}
	for _, app := range in.Apps {
		apps[app] = accesstoken.Person
	}
	i := &identity{scope: scope, log: log.With("api", what), gate: make(chan struct{}, 1),
		config: accesstoken.Config{Issuer: in.Issuer, Audience: service, Key: key, Callers: apps, RootCAs: roots}}
	// A cancelled request checks the settings without contacting the issuer.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = accesstoken.Connect(ctx, i.config); errors.Is(err, accesstoken.ErrConfiguration) {
		return fail(errors.New("needs an https issuer without a trailing slash and at least one app"))
	}
	return i, nil
}

func (i *identity) connect(ctx context.Context) (*accesstoken.Verifier, error) {
	select {
	case i.gate <- struct{}{}:
		defer func() { <-i.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if i.verifier != nil {
		return i.verifier, nil
	}
	if time.Since(i.failed) < identityBackoff {
		return nil, manage.ErrUnavailable
	}
	v, err := accesstoken.Connect(ctx, i.config)
	if err != nil {
		if ctx.Err() == nil { // one caller giving up says nothing about Identity
			i.failed = time.Now()
			i.log.Error("identity", "error", "issuer is unreachable or its metadata is not acceptable")
		}
		return nil, err
	}
	i.verifier = v
	return v, nil
}

// person returns who signed in, after asking Identity whether the token is live.
func (i *identity) person(r *http.Request) (accesstoken.Principal, error) {
	none := accesstoken.Principal{}
	token, ok := bearer(r)
	if !ok {
		return none, errRefused
	}
	scope := i.scope + ".write"
	if reading(r) {
		scope = i.scope + ".read"
	}
	ctx, cancel := context.WithTimeout(r.Context(), identityDeadline)
	defer cancel()
	v, err := i.connect(ctx)
	if err != nil {
		return none, manage.ErrUnavailable
	}
	p, err := v.VerifyOnline(ctx, token, scope)
	if err != nil {
		var denied *accesstoken.Denied
		if !errors.As(err, &denied) {
			return none, manage.ErrUnavailable
		}
		i.log.Warn("sign-in", "action", r.Pattern, "outcome", denied.Code, "reason", denied.Reason)
		switch denied.Code {
		case accesstoken.InvalidToken:
			return none, errRefused
		case accesstoken.InsufficientScope:
			return none, &manage.Refusal{Scope: scope}
		}
		return none, manage.ErrUnavailable
	}
	if p.CallerType != accesstoken.Person || p.Intermediary {
		return none, errRefused
	}
	return p, nil
}

func reading(r *http.Request) bool { return r.Method == http.MethodGet || r.Method == http.MethodHead }

// bearer accepts one Authorization header and never a token in the address.
func bearer(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	return token, ok && strings.EqualFold(scheme, "Bearer") && token != ""
}

// consentCaller lets each signed-in person act for themselves.
func consentCaller(i *identity, tenant string) manage.Authenticator {
	return func(r *http.Request) (manage.Actor, error) {
		p, err := i.person(r)
		if err != nil {
			return manage.Actor{}, err
		}
		i.log.Info("sign-in", "action", r.Pattern, "outcome", "accepted")
		return manage.Actor{Tenant: tenant, Subject: p.Subject}, nil
	}
}

// operatorCaller admits only the people named in the configuration. A change also
// needs a recent sign-in.
func operatorCaller(i *identity, operators []operatorConfig) manage.Authenticator {
	return func(r *http.Request) (manage.Actor, error) {
		p, err := i.person(r)
		if err != nil {
			return manage.Actor{}, err
		}
		n := slices.IndexFunc(operators, func(o operatorConfig) bool { return o.Subject == p.Subject })
		if n < 0 {
			i.log.Warn("sign-in", "action", r.Pattern, "outcome", "not_an_operator")
			return manage.Actor{}, manage.ErrDenied
		}
		o := operators[n]
		if !reading(r) && time.Since(p.SignedInAt) > operatorSignIn {
			i.log.Warn("sign-in", "action", r.Pattern, "operator", o.Name, "outcome", "sign_in_too_old")
			return manage.Actor{}, &manage.Refusal{MaxAge: operatorSignIn}
		}
		i.log.Info("sign-in", "action", r.Pattern, "operator", o.Name, "outcome", "accepted")
		return manage.Actor{Tenant: o.Tenant, Subject: p.Subject}, nil
	}
}

// operatorStores gives each operator their own database login, so the history
// shows who made a change.
type operatorStores map[string]manage.OperatorStore

func (s operatorStores) of(a manage.Actor) (manage.OperatorStore, error) {
	if store := s[a.Subject]; store != nil {
		return store, nil
	}
	return nil, manage.ErrDenied
}

func (s operatorStores) Subscriptions(ctx context.Context, a manage.Actor, after int64, limit int) ([]manage.Subscription, error) {
	store, err := s.of(a)
	if err != nil {
		return nil, err
	}
	return store.Subscriptions(ctx, a, after, limit)
}

func (s operatorStores) Create(ctx context.Context, a manage.Actor, v manage.Subscription) (int64, int64, error) {
	store, err := s.of(a)
	if err != nil {
		return 0, 0, err
	}
	return store.Create(ctx, a, v)
}

func (s operatorStores) Update(ctx context.Context, a manage.Actor, v manage.Subscription) (int64, bool, error) {
	store, err := s.of(a)
	if err != nil {
		return 0, false, err
	}
	return store.Update(ctx, a, v)
}

func (s operatorStores) Enable(ctx context.Context, a manage.Actor, id int64, enabled bool) (int64, error) {
	store, err := s.of(a)
	if err != nil {
		return 0, err
	}
	return store.Enable(ctx, a, id, enabled)
}

func (s operatorStores) Remove(ctx context.Context, a manage.Actor, id int64) error {
	store, err := s.of(a)
	if err != nil {
		return err
	}
	return store.Remove(ctx, a, id)
}

func (s operatorStores) History(ctx context.Context, a manage.Actor, before int64, limit int) ([]manage.Change, error) {
	store, err := s.of(a)
	if err != nil {
		return nil, err
	}
	return store.History(ctx, a, before, limit)
}
