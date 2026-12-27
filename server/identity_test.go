package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
	"github.com/GoreeCloud/relay"
	"github.com/GoreeCloud/relay/internal/pgtest"
	"github.com/GoreeCloud/relay/manage"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// issuer is a stand-in for one Identity Space. It checks each API's signed proof
// and answers only for tokens that name that API, as Identity does.
type issuer struct {
	t       testing.TB
	url     string
	ca      string // PEM
	signer  jose.Signer
	mu      sync.Mutex
	down    bool
	clients map[string]jose.JSONWebKeySet
	revoked map[string]bool
	calls   int
}

func newIssuer(t testing.TB) *issuer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := &issuer{t: t, clients: map[string]jose.JSONWebKeySet{}, revoked: map[string]bool{}}
	if s.signer, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("at+jwt")); err != nil {
		t.Fatal(err)
	}
	answer := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /realms/home/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, object{"issuer": s.url, "jwks_uri": s.url + "/certs", "introspection_endpoint": s.url + "/check"})
	})
	mux.HandleFunc("GET /realms/home/certs", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /realms/home/check", func(w http.ResponseWriter, r *http.Request) {
		client := r.PostFormValue("client_id")
		var proof jwt.Claims
		signed, err := jwt.ParseSigned(r.PostFormValue("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
		if err != nil || signed.Claims(s.clients[client], &proof) != nil ||
			proof.Validate(jwt.Expected{Issuer: client, Subject: client, AnyAudience: jwt.Audience{s.url}, Time: time.Now()}) != nil {
			http.Error(w, "{}", http.StatusUnauthorized)
			return
		}
		var c struct {
			jwt.Claims
			Client string `json:"client_id"`
			Scope  string `json:"scope"`
		}
		token, err := jwt.ParseSigned(r.PostFormValue("token"), []jose.SignatureAlgorithm{jose.RS256})
		if err != nil || token.Claims(&key.PublicKey, &c) != nil || !c.Audience.Contains(client) || s.revoked[c.ID] {
			answer(w, object{"active": false})
			return
		}
		answer(w, object{"active": true, "iss": c.Issuer, "sub": c.Subject, "client_id": c.Client, "jti": c.ID, "scope": c.Scope})
	})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.calls++; s.down {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	server.StartTLS()
	t.Cleanup(server.Close)
	s.url = server.URL + "/realms/home"
	s.ca = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	return s
}

func (s *issuer) set(f func()) { s.mu.Lock(); defer s.mu.Unlock(); f() }

// register makes an API's key and returns the file name.
func (s *issuer) register(dir, client, file string) string {
	s.t.Helper()
	key, err := accesstoken.NewClientKey()
	if err != nil {
		s.t.Fatal(err)
	}
	if err = key.Save(filepath.Join(dir, file)); err != nil {
		s.t.Fatal(err)
	}
	public, err := accesstoken.PublicKeys(key)
	var set jose.JSONWebKeySet
	if err != nil || json.Unmarshal(public, &set) != nil {
		s.t.Fatal("public key")
	}
	s.set(func() { s.clients[client] = set })
	return file
}

// token signs in sub through an app. change may alter any claim.
func (s *issuer) token(service, scope, sub string, change ...func(object)) string {
	s.t.Helper()
	now := time.Now()
	claims := object{"iss": s.url, "aud": service, "sub": sub, "scope": "openid " + scope, "client_id": "relay-app", "azp": "relay-app",
		"jti": strconv.FormatInt(now.UnixNano(), 36), "iat": now.Unix(), "exp": now.Add(4 * time.Minute).Unix(), "auth_time": now.Add(-time.Minute).Unix()}
	for _, f := range change {
		f(claims)
	}
	text, err := jwt.Signed(s.signer).Claims(claims).Serialize()
	if err != nil {
		s.t.Fatal(err)
	}
	return text
}

func with(name string, value any) func(object) { return func(c object) { c[name] = value } }

func TestSignIn(t *testing.T) {
	dir, idp := t.TempDir(), newIssuer(t)
	put(t, dir, "idp.pem", idp.ca, 0o644)
	c := &config{dir: dir}
	in := identityConfig{Issuer: idp.url, CAFile: "idp.pem", Apps: []string{"relay-app"}}
	in.KeyFile = idp.register(dir, consentService, "consent.pem")
	var out buffer
	log := slog.New(slog.NewJSONHandler(&out, nil))
	consentID, err := c.identity("consent_api", consentService, consentScope, in, log)
	if err != nil {
		t.Fatal(err)
	}
	in.KeyFile = idp.register(dir, operatorService, "operator.pem")
	operatorID, err := c.identity("operator_api", operatorService, operatorScope, in, log)
	if err != nil {
		t.Fatal(err)
	}
	if idp.calls != 0 {
		t.Error("checking the settings contacted the issuer")
	}
	consent := consentCaller(consentID, "home")
	operator := operatorCaller(operatorID, []operatorConfig{{Name: "boss", Subject: "boss-id", Tenant: "home"}})
	ask := func(a manage.Authenticator, method string, headers ...string) string {
		r := httptest.NewRequest(method, "/x?access_token=ignored", nil)
		for _, h := range headers {
			r.Header.Add("Authorization", h)
		}
		who, err := a(r)
		if err != nil {
			return err.Error()
		}
		return who.Tenant + "/" + who.Subject
	}
	const refused, unavailable, more, denied = "sign-in refused", "authentication unavailable", "refused: more is needed", "denied"
	read, write := consentScope+".read", consentScope+".write"
	ana := idp.token(consentService, read, "ana-id")
	for name, r := range map[string][2]string{
		"own":                     {ask(consent, "GET", "Bearer "+ana), "home/ana-id"},
		"scheme in lower case":    {ask(consent, "GET", "bearer "+ana), "home/ana-id"},
		"write":                   {ask(consent, "PUT", "Bearer "+idp.token(consentService, write, "ana-id")), "home/ana-id"},
		"old sign-in may consent": {ask(consent, "DELETE", "Bearer "+idp.token(consentService, write, "ana-id", with("auth_time", 1))), "home/ana-id"},
		"no token":                {ask(consent, "GET"), refused},
		"two headers":             {ask(consent, "GET", "Bearer "+ana, "Bearer "+ana), refused},
		"basic":                   {ask(consent, "GET", "Basic "+ana), refused},
		"read token for a write":  {ask(consent, "PUT", "Bearer "+ana), more},
		"write token for a read":  {ask(consent, "GET", "Bearer "+idp.token(consentService, write, "ana-id")), more},
		"operator token":          {ask(consent, "GET", "Bearer "+idp.token(operatorService, read, "ana-id")), refused},
		"two services":            {ask(consent, "GET", "Bearer "+idp.token(consentService, read, "ana-id", with("aud", []string{consentService, operatorService}))), refused},
		"other issuer":            {ask(consent, "GET", "Bearer "+idp.token(consentService, read, "ana-id", with("iss", "https://other.example"))), refused},
		"expired":                 {ask(consent, "GET", "Bearer "+idp.token(consentService, read, "ana-id", with("iat", time.Now().Unix()-300), with("exp", time.Now().Unix()-60))), refused},
		"too long":                {ask(consent, "GET", "Bearer "+idp.token(consentService, read, "ana-id", with("exp", time.Now().Unix()+3600))), refused},
		"unknown app":             {ask(consent, "GET", "Bearer "+idp.token(consentService, read, "ana-id", with("azp", "x"), with("client_id", "x"))), refused},
		"service account":         {ask(consent, "GET", "Bearer "+idp.token(consentService, read, "ana-id", func(c object) { delete(c, "auth_time") })), refused},
		"altered":                 {ask(consent, "GET", "Bearer "+ana[:len(ana)-8]+"AAAAAAAA"), refused},

		"operator":                 {ask(operator, "POST", "Bearer "+idp.token(operatorService, operatorScope+".write", "boss-id")), "home/boss-id"},
		"not an operator":          {ask(operator, "GET", "Bearer "+idp.token(operatorService, operatorScope+".read", "ana-id")), denied},
		"person's token":           {ask(operator, "GET", "Bearer "+idp.token(consentService, read, "boss-id")), refused},
		"old sign-in may not edit": {ask(operator, "POST", "Bearer "+idp.token(operatorService, operatorScope+".write", "boss-id", with("auth_time", time.Now().Unix()-400))), more},
		"old sign-in may read":     {ask(operator, "GET", "Bearer "+idp.token(operatorService, operatorScope+".read", "boss-id", with("auth_time", time.Now().Unix()-400))), "home/boss-id"},
	} {
		if r[0] != r[1] {
			t.Errorf("%s: %q, want %q", name, r[0], r[1])
		}
	}

	// A withdrawn token, an outage and an unknown key.
	live, _ := jwt.ParseSigned(ana, []jose.SignatureAlgorithm{jose.RS256})
	var claims jwt.Claims
	_ = live.UnsafeClaimsWithoutVerification(&claims)
	idp.set(func() { idp.revoked[claims.ID] = true })
	if got := ask(consent, "GET", "Bearer "+ana); got != refused {
		t.Error("revoked token", got)
	}
	bo := "Bearer " + idp.token(consentService, read, "bo-id")
	idp.set(func() { idp.down = true })
	if got := ask(consent, "GET", bo); got != unavailable {
		t.Error("outage", got)
	}
	idp.set(func() { idp.down = false })
	if got := ask(consent, "GET", bo); got != "home/bo-id" {
		t.Error("after the outage", got)
	}
	idp.register(t.TempDir(), consentService, "other.pem")
	if got := ask(consent, "GET", bo); got != unavailable {
		t.Error("key unknown to Identity", got)
	}
	for _, private := range []string{"ana-id", "boss-id", "bo-id", ana, bo[7:], idp.url} {
		if strings.Contains(out.String(), private) {
			t.Error("log discloses", private)
		}
	}
	if !strings.Contains(out.String(), `"operator":"boss","outcome":"accepted"`) {
		t.Error("log does not name the operator")
	}
}

func TestIdentityOutageAtStart(t *testing.T) {
	dir, idp := t.TempDir(), newIssuer(t)
	put(t, dir, "idp.pem", idp.ca, 0o644)
	idp.down = true
	i, err := (&config{dir: dir}).identity("consent_api", consentService, consentScope, identityConfig{Issuer: idp.url, CAFile: "idp.pem",
		Apps: []string{"relay-app"}, KeyFile: idp.register(dir, consentService, "key.pem")}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if _, err = i.connect(t.Context()); err == nil {
			t.Fatal("connected to an issuer that is down")
		}
	}
	idp.set(func() {
		if idp.calls != 1 {
			t.Error("an outage caused a request flood", idp.calls)
		}
		idp.down = false
	})
	i.failed = time.Time{}
	if _, err = i.connect(t.Context()); err != nil {
		t.Error(err)
	}
}

func TestManagementConfiguration(t *testing.T) {
	dir, idp := t.TempDir(), newIssuer(t)
	put(t, dir, "key", secretKey(pgtest.Random(t)), 0o400)
	put(t, dir, "db", "host=/run/pg user=x", 0o440)
	put(t, dir, "idp.pem", idp.ca, 0o644)
	idp.register(dir, consentService, "consent.pem")
	idp.register(dir, operatorService, "operator.pem")
	base := func() object {
		return object{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0",
			"publishers":   []object{{"name": "alpha", "source": source, "key_files": []string{"key"}, "database_url_file": "db"}},
			"tenants":      []object{{"name": "home", "database_url_file": "db"}},
			"operator_api": operatorAPI(idp.url), "consent_api": consentAPI(idp.url)}
	}
	if err := checkConfig(putJSON(t, dir, base())); err != nil {
		t.Fatal(err)
	}
	in := func(c object, api string) object { return c[api].(object)["identity"].(object) }
	for name, change := range map[string]func(object){
		"public operator listener": func(c object) { c["operator_api"].(object)["listen"] = ":9000" },
		"public consent listener":  func(c object) { c["consent_api"].(object)["listen"] = "0.0.0.0:9000" },
		"no listener":              func(c object) { delete(c["consent_api"].(object), "listen") },
		"no operators":             func(c object) { c["operator_api"].(object)["operators"] = []object{} },
		"operator without subject": func(c object) { delete(c["operator_api"].(object)["operators"].([]object)[0], "subject") },
		"operator for everyone":    func(c object) { c["operator_api"].(object)["operators"].([]object)[0]["subject"] = "*" },
		"repeated operator": func(c object) {
			a := c["operator_api"].(object)
			a["operators"] = append(a["operators"].([]object), a["operators"].([]object)...)
		},
		"unknown operator tenant": func(c object) { c["operator_api"].(object)["operators"].([]object)[0]["tenant"] = "x" },
		"unknown consent tenant":  func(c object) { c["consent_api"].(object)["tenant"] = "x" },
		"same key":                func(c object) { in(c, "consent_api")["key_file"] = "operator.pem" },
		"signing key as identity": func(c object) { in(c, "consent_api")["key_file"] = "key" },
		"no key":                  func(c object) { delete(in(c, "consent_api"), "key_file") },
		"no apps":                 func(c object) { in(c, "consent_api")["apps"] = []string{} },
		"plain http issuer":       func(c object) { in(c, "consent_api")["issuer"] = "http://identity.example/realms/home" },
		"trailing slash":          func(c object) { in(c, "operator_api")["issuer"] = idp.url + "/" },
		"missing ca":              func(c object) { in(c, "operator_api")["ca_file"] = "absent" },
	} {
		c := base()
		change(c)
		if err := checkConfig(putJSON(t, dir, c)); err == nil {
			t.Error("accepted", name)
		}
	}
	if idp.calls != 0 {
		t.Error("checking a configuration contacted the issuer")
	}
}

func operatorAPI(issuer string) object {
	return object{"listen": "127.0.0.1:0", "identity": object{"issuer": issuer, "key_file": "operator.pem", "ca_file": "idp.pem", "apps": []string{"relay-app"}},
		"operators": []object{{"name": "boss", "subject": "boss-id", "tenant": "home", "database_url_file": "db"}}}
}

func consentAPI(issuer string) object {
	return object{"listen": "127.0.0.1:0", "identity": object{"issuer": issuer, "key_file": "consent.pem", "ca_file": "idp.pem", "apps": []string{"relay-app"}},
		"tenant": "home", "database_url_file": "db"}
}

// TestManagementServer runs the whole server: an operator arranges a connection,
// only the person named can agree to it, and then their events flow.
func TestManagementServer(t *testing.T) {
	db := pgtest.Start(t)
	dir, idp := t.TempDir(), newIssuer(t)
	key := pgtest.Random(t)
	put(t, dir, "in.key", secretKey(key), 0o400)
	put(t, dir, "idp.pem", idp.ca, 0o644)
	idp.register(dir, consentService, "consent.pem")
	idp.register(dir, operatorService, "operator.pem")
	for _, login := range []string{"pub", "work", "boss", "aide", "people"} {
		put(t, dir, login+".db", db.URL(login), 0o400)
		db.Admin("CREATE ROLE " + login + " LOGIN;")
	}
	db.Admin(`GRANT relay_publisher TO pub; GRANT relay_worker TO work; GRANT relay_operator TO boss, aide; GRANT relay_consent TO people;
INSERT INTO relay.source_policy VALUES ('home','` + source + `',300,100);
INSERT INTO relay.publisher_grant VALUES ('pub','` + source + `','home',true);
INSERT INTO relay.worker_grant VALUES ('work','home',true);
INSERT INTO relay.operator_grant(principal,tenant,enabled) VALUES ('boss','home',true),('aide','home',true);
INSERT INTO relay.consent_grant(principal,tenant,subject,enabled) VALUES ('people','home','*',true);`)
	operators, consents := operatorAPI(idp.url), consentAPI(idp.url)
	operators["operators"] = []object{{"name": "boss", "subject": "boss-id", "tenant": "home", "database_url_file": "boss.db"},
		{"name": "aide", "subject": "aide-id", "tenant": "home", "database_url_file": "aide.db"}}
	consents["database_url_file"] = "people.db"
	base := object{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0",
		"publishers":   []object{{"name": "alpha", "source": source, "key_files": []string{"in.key"}, "database_url_file": "pub.db"}},
		"tenants":      []object{{"name": "home", "database_url_file": "work.db", "workers": 1}},
		"operator_api": operators, "consent_api": consents}

	// Identity is down at the start. Events must not depend on it.
	idp.set(func() { idp.down = true })
	var out buffer
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	reload, addresses, ended := make(chan os.Signal), make(chan []string, 1), make(chan error, 1)
	path := putJSON(t, dir, base)
	go func() {
		ended <- run(ctx, path, reload, slog.New(slog.NewJSONHandler(&out, nil)), func(a ...string) { addresses <- a })
	}()
	var at []string
	select {
	case at = <-addresses:
	case err := <-ended:
		t.Fatal(err)
	}
	const operator, consent = 2, 3
	call := func(api int, method, target, token, body string) (int, object) {
		t.Helper()
		r, _ := http.NewRequest(method, "http://"+at[api]+target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var got object
		_ = json.Unmarshal(b, &got)
		return resp.StatusCode, got
	}
	send := func(id string) int {
		t.Helper()
		body := []byte(`{"specversion":"1.0","source":"` + source + `","id":"` + id + `","type":"example.created"}`)
		ts := time.Now().Unix()
		sig, err := relay.Sign(key, id, ts, body)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := http.NewRequest("POST", "http://"+at[0]+"/v1/publishers/alpha/events", bytes.NewReader(body))
		r.Header = http.Header{"Content-Type": {"application/cloudevents+json"}, "Webhook-Id": {id},
			"Webhook-Timestamp": {strconv.FormatInt(ts, 10)}, "Webhook-Signature": {sig}}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	boss := func(verb string) string { return idp.token(operatorService, operatorScope+"."+verb, "boss-id") }
	person := func(who, verb string) string { return idp.token(consentService, consentScope+"."+verb, who) }
	deliveries := func(id string) string {
		return db.Admin("SELECT count(*) FROM relay.delivery d JOIN relay.event e ON e.id=d.event_id WHERE e.event_key='" + id + "';")
	}

	if c, _ := call(consent, "GET", "/v1/consents", person("ana-id", "read"), ""); c != 503 {
		t.Error("answered while Identity is down", c)
	}
	if c := send("outage"); c != 202 {
		t.Error("events depend on Identity", c)
	}
	idp.set(func() { idp.down = false })
	until(t, "sign-in after the outage", func() bool {
		c, _ := call(consent, "GET", "/v1/consents", person("ana-id", "read"), "")
		return c == 200
	})

	// Each API has its own address and answers for nothing else.
	for _, r := range []struct {
		api          int
		path, token  string
		code         int
		what, method string
	}{
		{0, "/v1/subscriptions", boss("read"), 404, "operators at the event address", "GET"},
		{0, "/v1/consents", person("ana-id", "read"), 404, "people at the event address", "GET"},
		{operator, "/v1/consents", boss("read"), 404, "consent at the operator address", "GET"},
		{consent, "/v1/subscriptions", person("ana-id", "read"), 404, "operators at the consent address", "GET"},
		{operator, "/v1/publishers/alpha/events", "", 404, "events at the operator address", "POST"},
		{operator, "/v1/subscriptions", person("boss-id", "read"), 401, "a person's token for operators", "GET"},
		{consent, "/v1/consents", boss("read"), 401, "an operator's token for consent", "GET"},
		{operator, "/v1/subscriptions", "", 401, "nobody", "GET"},
		{operator, "/v1/subscriptions", idp.token(operatorService, operatorScope+".read", "ana-id"), 403, "someone who is not an operator", "GET"},
	} {
		if c, _ := call(r.api, r.method, r.path, r.token, ""); c != r.code {
			t.Error(r.what, c)
		}
	}

	c, made := call(operator, "POST", "/v1/subscriptions", boss("write"), `{"source":"`+source+`","subscriber":"lamp","subject":"ana-id","event_types":["*"],"endpoint":"https://lamp.example/hook","notice":{"app":"Lamp app","place":"Hall lamp","place_kind":"light","what":"That someone is home","when":"When the door opens","kept":"The lamp keeps nothing."}}`)
	if c != 201 {
		t.Fatal(c, made)
	}
	id := strconv.Itoa(int(made["id"].(float64)))
	if c, _ = call(operator, "PUT", "/v1/subscriptions/"+id+"/enabled", idp.token(operatorService, operatorScope+".write", "aide-id"), `{"enabled":true}`); c != 200 {
		t.Fatal("second operator", c)
	}
	if send("before"); deliveries("before") != "0" {
		t.Error("released without consent")
	}
	if c, _ = call(consent, "PUT", "/v1/consents/"+id, person("bo-id", "write"), `{"consent":true,"revision":2}`); c != 404 {
		t.Error("someone else could decide", c)
	}
	_, list := call(consent, "GET", "/v1/consents", person("ana-id", "read"), "")
	seen := list["items"].([]any)[0].(object)
	if c, got := call(consent, "PUT", "/v1/consents/"+id, person("ana-id", "write"), `{"consent":true,"revision":`+strconv.Itoa(int(seen["revision"].(float64)))+`}`); c != 200 || got["consent"] != true {
		t.Fatal("grant", c, got)
	}
	if send("after"); deliveries("after") != "1" {
		t.Error("not released after consent")
	}

	// A reload keeps the APIs working; changing an address needs a restart.
	again := func(c object, want string) {
		t.Helper()
		before := strings.Count(out.String(), want)
		putJSON(t, dir, c)
		reload <- os.Interrupt
		until(t, want, func() bool { return strings.Count(out.String(), want) > before })
	}
	fewer := maps.Clone(base)
	only := maps.Clone(operators)
	only["operators"] = operators["operators"].([]object)[:1]
	fewer["operator_api"] = only
	again(fewer, `"msg":"reloaded"`)
	if c, _ = call(operator, "GET", "/v1/subscriptions", idp.token(operatorService, operatorScope+".read", "aide-id"), ""); c != 403 {
		t.Error("removed operator still admitted", c)
	}
	without := maps.Clone(base)
	delete(without, "operator_api")
	again(without, "reload failed")

	if c, got := call(consent, "DELETE", "/v1/consents", person("ana-id", "write"), ""); c != 200 || got["withdrawn"] != 1.0 {
		t.Error("withdraw", c, got)
	}
	if send("later"); deliveries("later") != "0" {
		t.Error("released after withdrawal")
	}
	_, log := call(operator, "GET", "/v1/subscription-history", boss("read"), "")
	who := []string{}
	for _, e := range log["items"].([]any) {
		who = append(who, e.(object)["by"].(string))
	}
	if strings.Join(who, " ") != "people people aide boss" {
		t.Error("history does not show who acted", who)
	}
	stop()
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(25 * time.Second):
		t.Fatal("did not stop")
	}
	for _, private := range []string{"ana-id", "boss-id", "eyJ", idp.url, "lamp.example", db.Dir} {
		if strings.Contains(out.String(), private) {
			t.Error("log discloses", private)
		}
	}
}
