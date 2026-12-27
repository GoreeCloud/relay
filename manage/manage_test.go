package manage

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fake struct {
	calls []string
	err   error
	who   Actor
	sub   Subscription
	n     int
}

func (f *fake) note(s string) error { f.calls = append(f.calls, s); return f.err }

func (f *fake) Subscriptions(_ context.Context, _ Actor, _ int64, _ int) ([]Subscription, error) {
	return make([]Subscription, f.n), f.note("list")
}
func (f *fake) Create(_ context.Context, a Actor, s Subscription) (int64, int64, error) {
	f.who, f.sub = a, s
	return 7, 1, f.note("create")
}
func (f *fake) Update(_ context.Context, _ Actor, s Subscription) (int64, bool, error) {
	f.sub = s
	return 3, false, f.note("update")
}
func (f *fake) Enable(context.Context, Actor, int64, bool) (int64, error) {
	return 2, f.note("enable")
}
func (f *fake) Remove(context.Context, Actor, int64) error { return f.note("remove") }
func (f *fake) History(context.Context, Actor, int64, int) ([]Change, error) {
	return nil, f.note("history")
}
func (f *fake) Connections(_ context.Context, a Actor, _ int64, _ int) ([]Connection, error) {
	f.who = a
	return []Connection{{ID: 4}}, f.note("connections")
}
func (f *fake) Decide(_ context.Context, a Actor, _ int64, consent bool, _ int64) (Decision, error) {
	f.who = a
	return Decision{Consent: consent, Revision: 5, Changed: true}, f.note("decide")
}
func (f *fake) WithdrawAll(context.Context, Actor) (int, error) { return 3, f.note("withdraw") }
func (f *fake) Decisions(context.Context, Actor, int64, int) ([]PersonalChange, error) {
	return nil, f.note("decisions")
}

func bearer(r *http.Request) (Actor, error) {
	switch r.Header.Get("Authorization") {
	case "Bearer ana":
		return Actor{"home", "ana"}, nil
	case "Bearer nobody":
		return Actor{Tenant: "home"}, nil
	case "Bearer stranger":
		return Actor{"home", "ana"}, ErrDenied
	case "Bearer narrow":
		return Actor{"home", "ana"}, &Refusal{Scope: "x.y.write"}
	case "Bearer stale":
		return Actor{"home", "ana"}, &Refusal{MaxAge: 5 * time.Minute}
	case "Bearer outage":
		return Actor{"home", "ana"}, ErrUnavailable
	}
	return Actor{"home", "ana"}, errors.New("detail that must not leak")
}

func call(h http.Handler, method, target, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func setup(t *testing.T) (operator, consent http.Handler, f *fake) {
	t.Helper()
	f = &fake{}
	operator, err := NewOperator(bearer, f)
	if err != nil {
		t.Fatal(err)
	}
	if consent, err = NewConsent(bearer, f); err != nil {
		t.Fatal(err)
	}
	return operator, consent, f
}

const create = `{"source":"urn:x","subscriber":"lamp","subject":"ana","event_types":["*"],"endpoint":"https://x.example","notice":{"app":"Lamp app","place":"Hall lamp","place_kind":"light","what":"That someone is home","when":"When the door opens","kept":"The lamp keeps nothing."}}`

var routes = []struct {
	consent                    bool
	method, path, body, action string
	code                       int
}{
	{false, "GET", "/v1/subscriptions", "", "list", 200},
	{false, "POST", "/v1/subscriptions", create, "create", 201},
	{false, "PUT", "/v1/subscriptions/7", `{"revision":2,"subject":"ana","event_types":["a"],"endpoint":"https://y.example","max_in_flight":2}`, "update", 200},
	{false, "PUT", "/v1/subscriptions/7/enabled", `{"enabled":true}`, "enable", 200},
	{false, "DELETE", "/v1/subscriptions/7", "", "remove", 204},
	{false, "GET", "/v1/subscription-history?before=9&limit=5", "", "history", 200},
	{true, "GET", "/v1/consents", "", "connections", 200},
	{true, "PUT", "/v1/consents/4", `{"consent":true,"revision":4}`, "decide", 200},
	{true, "PUT", "/v1/consents/4", `{"consent":false}`, "decide", 200},
	{true, "DELETE", "/v1/consents", "", "withdraw", 200},
	{true, "GET", "/v1/consent-history", "", "decisions", 200},
}

func TestEveryRouteAuthenticatesFirst(t *testing.T) {
	for _, r := range routes {
		operator, consent, f := setup(t)
		h := operator
		if r.consent {
			h = consent
		}
		for token, code := range map[string]int{"": 401, "wrong": 401, "outage": 503, "stranger": 403, "narrow": 403, "stale": 401} {
			if w := call(h, r.method, r.path, token, r.body); w.Code != code || strings.Contains(w.Body.String(), "leak") {
				t.Error(r.method, r.path, token, w.Code, w.Body)
			}
		}
		if r.consent {
			if w := call(h, r.method, r.path, "nobody", r.body); w.Code != 401 {
				t.Error("no person", r.path, w.Code)
			}
		}
		if len(f.calls) != 0 {
			t.Fatal("reached the store unauthenticated", f.calls)
		}
		w := call(h, r.method, r.path, "ana", r.body)
		if w.Code != r.code || strings.Join(f.calls, ",") != r.action || w.Header().Get("Cache-Control") != "no-store" {
			t.Error(r.method, r.path, w.Code, w.Body, f.calls)
		}
		// The two APIs do not answer for each other.
		other := consent
		if r.consent {
			other = operator
		}
		if w := call(other, r.method, r.path, "ana", r.body); w.Code != 404 {
			t.Error("served by the other API", r.path, w.Code)
		}
	}
}

func TestIdentityComesOnlyFromTheAuthenticator(t *testing.T) {
	operator, consent, f := setup(t)
	call(operator, "POST", "/v1/subscriptions?tenant=other", "ana", create)
	if f.who.Tenant != "home" || f.sub.MaxInFlight != 4 || f.sub.Subject != "ana" || f.sub.Notice.Place != "Hall lamp" || f.sub.Consent || f.sub.Enabled {
		t.Error(f.who, f.sub)
	}
	call(consent, "PUT", "/v1/consents/4?subject=ben", "ana", `{"consent":true,"revision":4}`)
	if f.who != (Actor{"home", "ana"}) {
		t.Error(f.who)
	}
	for _, body := range []string{ // an operator cannot smuggle consent in, nor a person someone else
		strings.Replace(create, "{", `{"consent":true,`, 1), strings.Replace(create, "{", `{"enabled":true,`, 1), strings.Replace(create, "{", `{"tenant":"x",`, 1)} {
		if w := call(operator, "POST", "/v1/subscriptions", "ana", body); w.Code != 400 {
			t.Error(body, w.Code)
		}
	}
	if w := call(consent, "PUT", "/v1/consents/4", "ana", `{"consent":true,"revision":4,"subject":"ben"}`); w.Code != 400 {
		t.Error(w.Code)
	}
}

func TestInvalidRequestsDoNotReachTheStore(t *testing.T) {
	operator, consent, f := setup(t)
	for _, r := range []struct {
		h                  http.Handler
		method, path, body string
		code               int
	}{
		{consent, "PUT", "/v1/consents/4", `{"consent":true}`, 400},
		{consent, "PUT", "/v1/consents/4", `{"revision":4}`, 400},
		{consent, "PUT", "/v1/consents/4", `{"consent":null,"revision":4}`, 400},
		{consent, "PUT", "/v1/consents/4", `{"consent":"yes","revision":4}`, 400},
		{consent, "PUT", "/v1/consents/4", `{"consent":false}{}`, 400},
		{consent, "PUT", "/v1/consents/4", ``, 400},
		{consent, "PUT", "/v1/consents/0", `{"consent":false}`, 404},
		{consent, "PUT", "/v1/consents/x", `{"consent":false}`, 404},
		{operator, "PUT", "/v1/subscriptions/7/enabled", `{}`, 400},
		{operator, "POST", "/v1/subscriptions", `{"source":"` + strings.Repeat("x", maxBody) + `"}`, 400},
		{operator, "GET", "/v1/subscriptions?limit=0", "", 400},
		{operator, "GET", "/v1/subscriptions?limit=101", "", 400},
		{operator, "GET", "/v1/subscriptions?after=-1", "", 400},
		{consent, "GET", "/v1/consent-history?before=x", "", 400},
		{consent, "POST", "/v1/consents", "", 405},
	} {
		if w := call(r.h, r.method, r.path, "ana", r.body); w.Code != r.code {
			t.Error(r.method, r.path, r.body[:min(40, len(r.body))], w.Code)
		}
	}
	r := httptest.NewRequest("PUT", "/v1/consents/4", strings.NewReader(`{"consent":false}`))
	r.Header.Set("Authorization", "Bearer ana")
	r.Header.Set("Content-Type", "text/plain") // what another website's form could send
	w := httptest.NewRecorder()
	if consent.ServeHTTP(w, r); w.Code != 400 {
		t.Error(w.Code)
	}
	if len(f.calls) != 0 {
		t.Error(f.calls)
	}
}

func TestStoreErrorsAndPaging(t *testing.T) {
	operator, consent, f := setup(t)
	for err, code := range map[error]int{ErrDenied: 403, ErrNotFound: 404, ErrChanged: 409, ErrExists: 409, ErrLimit: 409, ErrInvalid: 400, ErrUndescribed: 409,
		errors.New("host=db password"): 503} {
		f.err = err
		if w := call(consent, "PUT", "/v1/consents/4", "ana", `{"consent":false}`); w.Code != code || strings.Contains(w.Body.String(), "password") {
			t.Error(err, w.Code, w.Body)
		}
	}
	f.err = nil
	if w := call(consent, "GET", "/v1/consent-history", "ana", ""); strings.TrimSpace(w.Body.String()) != `{"items":[],"next":null}` {
		t.Error(w.Body)
	}
	for n, next := range map[int]string{1: `"next":null`, 2: `"next":0`} {
		f.n = n
		if w := call(operator, "GET", "/v1/subscriptions?limit=2", "ana", ""); !strings.Contains(w.Body.String(), next) {
			t.Error(n, w.Body)
		}
	}
	if _, err := NewOperator(nil, f); err == nil {
		t.Error("accepted no authenticator")
	}
	if _, err := NewConsent(bearer, nil); err == nil {
		t.Error("accepted no store")
	}
}

func TestRefusalsUseStandardTerms(t *testing.T) {
	_, consent, _ := setup(t)
	for token, want := range map[string][2]string{
		"":         {"Bearer", "unauthorized"},
		"wrong":    {`Bearer error="invalid_token"`, "unauthorized"},
		"narrow":   {`Bearer error="insufficient_scope", scope="x.y.write"`, "denied"},
		"stale":    {`Bearer error="insufficient_user_authentication", max_age=300`, "sign_in_again"},
		"stranger": {"", "denied"},
		"outage":   {"", "unavailable"},
	} {
		w := call(consent, "GET", "/v1/consents", token, "")
		if w.Header().Get("WWW-Authenticate") != want[0] || !strings.Contains(w.Body.String(), want[1]) {
			t.Error(token, w.Header(), w.Body)
		}
	}
}
