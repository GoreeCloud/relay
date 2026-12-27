package e2e

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/relay/internal/pgtest"
	"github.com/GoreeCloud/relay/manage"
	"github.com/GoreeCloud/relay/pgstore"
)

// The whole life of one connection through both APIs: arranged by an operator,
// agreed to by the person, changed, agreed to again and withdrawn.
func TestManagementAPIs(t *testing.T) {
	f := pgtest.Start(t)
	f.Admin(`CREATE ROLE pub LOGIN; CREATE ROLE op LOGIN; CREATE ROLE portal LOGIN;
GRANT relay_publisher TO pub; GRANT relay_operator TO op; GRANT relay_consent TO portal;
ALTER ROLE op SET default_transaction_isolation='serializable'; ALTER ROLE portal SET default_transaction_isolation='repeatable read';
INSERT INTO relay.source_policy VALUES('a','` + source + `',300,100);
INSERT INTO relay.publisher_grant VALUES('pub','` + source + `','a',true);
INSERT INTO relay.operator_grant VALUES('op','a',true); INSERT INTO relay.consent_grant VALUES('portal','a','*',true);`)
	open := func(login string) *sql.DB {
		db, err := sql.Open("pgx", f.URL(login))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	// Stands in for GoreeCloud Identity: the token is the person's identifier.
	sign := func(r *http.Request) (manage.Actor, error) {
		who, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			return manage.Actor{}, errors.New("no token")
		}
		return manage.Actor{Tenant: "a", Subject: who}, nil
	}
	os, err := pgstore.NewOperator(open("op"))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := pgstore.NewConsent(open("portal"))
	if err != nil {
		t.Fatal(err)
	}
	operator, err := manage.NewOperator(sign, os)
	if err != nil {
		t.Fatal(err)
	}
	consent, err := manage.NewConsent(sign, cs)
	if err != nil {
		t.Fatal(err)
	}
	do := func(h http.Handler, who, method, path, body string, code int) map[string]any {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+who)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %s as %s: %d %s, want %d", method, path, who, w.Code, w.Body, code)
		}
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	first := func(m map[string]any) map[string]any { return m["items"].([]any)[0].(map[string]any) }
	deliveries := func() string { return f.Admin("SELECT count(*) FROM relay.delivery WHERE state='pending';") }
	store, err := pgstore.New(open("pub"))
	if err != nil {
		t.Fatal(err)
	}
	publish := func(id string) {
		t.Helper()
		if _, err := store.Accept(t.Context(), source, []byte(`{"specversion":"1.0","source":"`+source+`","id":"`+id+`","type":"light.on"}`)); err != nil {
			t.Fatal(err)
		}
	}
	settings := `"subject":"ana","event_types":["light.on","light.off"],"endpoint":"https://%s.example/hook","max_in_flight":3,"notice":{"app":"Lamp app","place":"Hall lamp","place_kind":"light","what":"That someone is home","when":"When the door opens","kept":"The lamp keeps nothing."}`
	created := do(operator, "op", "POST", "/v1/subscriptions", `{"source":"`+source+`","subscriber":"lamp",`+fmt.Sprintf(settings, "one")+`}`, 201)
	path := fmt.Sprintf("/%v", created["id"])
	do(operator, "op", "POST", "/v1/subscriptions", `{"source":"`+source+`","subscriber":"lamp",`+fmt.Sprintf(settings, "one")+`}`, 409)
	do(operator, "op", "POST", "/v1/subscriptions", `{"source":"urn:unknown","subscriber":"lamp",`+fmt.Sprintf(settings, "one")+`}`, 400)
	do(operator, "op", "PUT", "/v1/subscriptions"+path+"/enabled", `{"enabled":true}`, 200)
	publish("before")
	if deliveries() != "0" {
		t.Error("delivered without consent")
	}

	c := first(do(consent, "ana", "GET", "/v1/consents", "", 200))
	if c["destination"] != "one.example" || c["enabled"] != true || c["consent"] != false || fmt.Sprint(c["event_types"]) != "[light.on light.off]" {
		t.Error(c)
	}
	if n := len(do(consent, "ben", "GET", "/v1/consents", "", 200)["items"].([]any)); n != 0 {
		t.Error("another person sees it")
	}
	do(consent, "ben", "PUT", "/v1/consents"+path, `{"consent":true,"revision":2}`, 404)
	if n := c["notice"].(map[string]any); n["place"] != "Hall lamp" || n["kept"] == "" || c["kept_hours"] != 25.0 || c["last_event"] != "requested" {
		t.Error(c)
	}
	do(consent, "ana", "PUT", "/v1/consents"+path, `{"consent":true,"revision":1}`, 409)
	do(consent, "ana", "PUT", "/v1/consents"+path, `{"consent":true,"revision":2}`, 200)
	publish("after")
	if deliveries() != "1" {
		t.Error("not delivered with consent")
	}

	// A new destination needs a new agreement.
	changed := do(operator, "op", "PUT", "/v1/subscriptions"+path, `{"revision":3,`+fmt.Sprintf(settings, "two")+`}`, 200)
	if changed["consent"] != false || changed["revision"] != 4.0 {
		t.Error(changed)
	}
	do(operator, "op", "PUT", "/v1/subscriptions"+path, `{"revision":3,`+fmt.Sprintf(settings, "three")+`}`, 409)
	do(consent, "ana", "PUT", "/v1/consents"+path, `{"consent":true,"revision":4}`, 200)
	if n := do(consent, "ana", "DELETE", "/v1/consents", "", 200)["withdrawn"]; n != 1.0 {
		t.Error("withdrawn", n)
	}
	publish("withdrawn")
	if deliveries() != "1" { // only the one from before the change, which no longer can be claimed
		t.Error("delivered after withdrawal")
	}

	// The activity says what happened, in order.
	events := []string{}
	for _, e := range do(consent, "ana", "GET", "/v1/consent-history", "", 200)["items"].([]any) {
		events = append(events, e.(map[string]any)["event"].(string))
	}
	if got := strings.Join(events, " "); got != "withdrawn allowed changed allowed resumed requested" {
		t.Error(got)
	}
	c = first(do(consent, "ana", "GET", "/v1/consents", "", 200))
	if at, err := time.Parse(time.RFC3339, c["last_at"].(string)); c["last_event"] != "withdrawn" || err != nil || time.Since(at) > time.Minute {
		t.Error(c)
	}

	// New words need a new agreement, and none at all cannot be saved.
	do(operator, "op", "PUT", "/v1/subscriptions"+path, `{"revision":6,"subject":"ana","event_types":["light.on"],"endpoint":"https://two.example/hook","max_in_flight":3}`, 400)

	// Both histories page from the newest, each in its own detail.
	h := do(operator, "op", "GET", "/v1/subscription-history?limit=2", "", 200)
	if e := first(h); e["by"] != "portal" || e["endpoint"] != "https://two.example/hook" || h["next"] == nil {
		t.Error(h)
	}
	older := do(operator, "op", "GET", fmt.Sprintf("/v1/subscription-history?before=%v", h["next"]), "", 200)
	if n := len(older["items"].([]any)); n != 4 {
		t.Error("older entries", n)
	}
	if e := first(do(consent, "ana", "GET", "/v1/consent-history", "", 200)); e["destination"] != "two.example" || e["by"] != nil || e["endpoint"] != nil {
		t.Error(e)
	}
	do(operator, "op", "DELETE", "/v1/subscriptions"+path, "", 204)
	do(operator, "op", "DELETE", "/v1/subscriptions"+path, "", 404)
	// The operator login cannot reach the consent functions even in code.
	wrong, err := pgstore.NewConsent(open("op"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = wrong.Decide(t.Context(), manage.Actor{Tenant: "a", Subject: "ana"}, 1, true, 1); !errors.Is(err, manage.ErrDenied) {
		t.Error(err)
	}
}
