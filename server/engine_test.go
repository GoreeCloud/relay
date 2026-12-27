package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"html"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
	"github.com/GoreeCloud/relay/internal/pgtest"
)

const callback = "http://127.0.0.1:18790/callback"

// engine is a disposable copy of the engine behind GoreeCloud Identity. It keeps
// its data in memory, listens only on this machine and holds synthetic people.
type engine struct {
	t          *testing.T
	base       string
	client     *http.Client
	roots      *x509.CertPool
	id, secret string
}

func startEngine(t *testing.T, dir string) *engine {
	image := os.Getenv("RELAY_E2E_IDENTITY_IMAGE")
	if image == "" {
		t.Skip("set RELAY_E2E_IDENTITY_IMAGE to an Identity or Keycloak image")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	put(t, dir, "idp.pem", string(cert), 0o644)
	files := filepath.Join(dir, "engine")
	if err = os.Mkdir(files, 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, files, "tls.crt", string(cert), 0o444)
	put(t, files, "tls.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})), 0o400)
	e := &engine{t: t, roots: x509.NewCertPool(), secret: hex.EncodeToString(pgtest.Random(t))}
	e.roots.AppendCertsFromPEM(cert)
	e.client = e.browser()
	put(t, files, "env", "KC_BOOTSTRAP_ADMIN_USERNAME=synthetic-admin\nKC_BOOTSTRAP_ADMIN_PASSWORD="+e.secret+"\n", 0o400)
	e.id = pgtest.Docker(t, "", "run", "-d", "--pull=never", "--label", "org.goreecloud.fixture=relay", "--user", strconv.Itoa(os.Getuid())+":0",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "1500m", "--cpus", "2", "--pids-limit", "512",
		"-p", "127.0.0.1::8443", "--env-file", filepath.Join(files, "env"), "-v", files+":/tls:ro", image, "start-dev", "--db=dev-mem",
		"--http-enabled=false", "--http-host=0.0.0.0", "--https-certificate-file=/tls/tls.crt", "--https-certificate-key-file=/tls/tls.key")
	t.Cleanup(func() { pgtest.Docker(t, "", "rm", "-f", "-v", e.id) })
	_, port, _ := strings.Cut(pgtest.Docker(t, "", "port", e.id, "8443/tcp"), ":")
	e.base = "https://localhost:" + port
	for range 180 {
		if resp, err := e.client.Get(e.base + "/realms/master"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return e
			}
		}
		time.Sleep(time.Second)
	}
	t.Fatal("the Identity engine did not start")
	return nil
}

func (e *engine) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Timeout: 20 * time.Second, Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.roots}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (e *engine) do(c *http.Client, r *http.Request, want int) ([]byte, http.Header) {
	e.t.Helper()
	resp, err := c.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		e.t.Fatalf("%s %s: %d, want %d: %.300s", r.Method, r.URL.Path, resp.StatusCode, want, b)
	}
	return b, resp.Header
}

func (e *engine) form(c *http.Client, target string, want int, values url.Values) ([]byte, http.Header) {
	e.t.Helper()
	r, _ := http.NewRequest("POST", target, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return e.do(c, r, want)
}

func decode[T any](t *testing.T, b []byte) (v T) {
	t.Helper()
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// admin changes the disposable realm as its administrator.
func (e *engine) admin(method, path string, want int, body any) []byte {
	e.t.Helper()
	answer, _ := e.form(e.client, e.base+"/realms/master/protocol/openid-connect/token", 200, url.Values{"grant_type": {"password"},
		"client_id": {"admin-cli"}, "username": {"synthetic-admin"}, "password": {e.secret}})
	b, _ := json.Marshal(body)
	r, _ := http.NewRequest(method, e.base+"/admin/realms"+path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+decode[map[string]any](e.t, answer)["access_token"].(string))
	out, _ := e.do(e.client, r, want)
	return out
}

func (e *engine) user(name string) object {
	e.t.Helper()
	return decode[[]object](e.t, e.admin("GET", "/family/users?exact=true&username="+name, 200, nil))[0]
}

type session struct {
	Access string `json:"access_token"`
	ID     string `json:"id_token"`
}

var action = regexp.MustCompile(`<form[^>]*action="([^"]+)"`)

// signIn uses the engine's own page in a new browser, with PKCE.
func (e *engine) signIn(app, person string, scopes ...string) session {
	e.t.Helper()
	b, at := e.browser(), e.base+"/realms/family/protocol/openid-connect/"
	verifier := hex.EncodeToString(pgtest.Random(e.t))
	sum := sha256.Sum256([]byte(verifier))
	r, _ := http.NewRequest("GET", at+"auth?"+url.Values{"client_id": {app}, "response_type": {"code"}, "redirect_uri": {callback},
		"scope": {"openid " + strings.Join(scopes, " ")}, "state": {"s"}, "nonce": {"n"}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}.Encode(), nil)
	page, _ := e.do(b, r, 200)
	form := action.FindSubmatch(page)
	if form == nil {
		e.t.Fatal("no sign-in form")
	}
	_, headers := e.form(b, html.UnescapeString(string(form[1])), 302, url.Values{"username": {person}, "password": {e.secret + person}})
	back, err := url.Parse(headers.Get("Location"))
	if err != nil || !strings.HasPrefix(back.String(), callback+"?") || back.Query().Get("code") == "" {
		e.t.Fatal("no code returned")
	}
	answer, _ := e.form(b, at+"token", 200, url.Values{"grant_type": {"authorization_code"}, "client_id": {app}, "redirect_uri": {callback},
		"code": {back.Query().Get("code")}, "code_verifier": {verifier}})
	return decode[session](e.t, answer)
}

// TestWithTheIdentityEngine repeats the main path with real sign-ins and the
// records that Identity's own generator prints (testdata/identity.json).
func TestWithTheIdentityEngine(t *testing.T) {
	dir := t.TempDir()
	e := startEngine(t, dir)
	db := pgtest.Start(t)
	text, err := os.ReadFile("testdata/identity.json")
	if err != nil {
		t.Fatal(err)
	}
	records := decode[struct{ Apis, Scopes, Apps []object }](t, text)
	people := []object{}
	for _, name := range []string{"ana", "bo", "boss"} {
		people = append(people, object{"username": name, "enabled": true, "email": name + "@example.invalid", "emailVerified": true, "firstName": "Made", "lastName": "Up",
			"credentials": []object{{"type": "password", "value": e.secret + name, "temporary": false}}})
	}
	e.admin("POST", "", 201, object{"realm": "family", "enabled": true, "registrationAllowed": false, "users": people})
	for _, api := range records.Apis {
		key, err := accesstoken.NewClientKey()
		if err != nil {
			t.Fatal(err)
		}
		if err = key.Save(filepath.Join(dir, api["clientId"].(string)+".key")); err != nil {
			t.Fatal(err)
		}
		public, err := accesstoken.PublicKeys(key)
		if err != nil {
			t.Fatal(err)
		}
		api["attributes"].(object)["jwks.string"], api["enabled"] = string(public), true
		e.admin("POST", "/family/clients", 201, api)
	}
	for _, scope := range records.Scopes {
		e.admin("POST", "/family/client-scopes", 201, scope)
	}
	for _, app := range records.Apps {
		app["enabled"] = true
		e.admin("POST", "/family/clients", 201, app)
	}

	put(t, dir, "in.key", secretKey(pgtest.Random(t)), 0o400)
	for _, login := range []string{"pub", "work", "boss", "people"} {
		put(t, dir, login+".db", db.URL(login), 0o400)
		db.Admin("CREATE ROLE " + login + " LOGIN;")
	}
	db.Admin(`GRANT relay_publisher TO pub; GRANT relay_worker TO work; GRANT relay_operator TO boss; GRANT relay_consent TO people;
INSERT INTO relay.source_policy VALUES ('home','` + source + `',300,100);
INSERT INTO relay.operator_grant(principal,tenant,enabled) VALUES ('boss','home',true);
INSERT INTO relay.consent_grant(principal,tenant,subject,enabled) VALUES ('people','home','*',true);`)
	ana, boss := e.user("ana")["id"].(string), e.user("boss")["id"].(string)
	issuer := e.base + "/realms/family"
	config := object{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0",
		"publishers": []object{{"name": "alpha", "source": source, "key_files": []string{"in.key"}, "database_url_file": "pub.db"}},
		"tenants":    []object{{"name": "home", "database_url_file": "work.db", "workers": 1}},
		"operator_api": object{"listen": "127.0.0.1:0", "identity": object{"issuer": issuer, "ca_file": "idp.pem", "key_file": "relayadmin-api.key", "apps": []string{"relay-console"}},
			"operators": []object{{"name": "first", "subject": boss, "tenant": "home", "database_url_file": "boss.db"}}},
		"consent_api": object{"listen": "127.0.0.1:0", "identity": object{"issuer": issuer, "ca_file": "idp.pem", "key_file": "relay-api.key", "apps": []string{"relay-app"}},
			"tenant": "home", "database_url_file": "people.db"}}
	var out buffer
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	addresses, ended := make(chan []string, 1), make(chan error, 1)
	path := putJSON(t, dir, config)
	go func() {
		ended <- run(ctx, path, nil, slog.New(slog.NewJSONHandler(&out, nil)), func(a ...string) { addresses <- a })
	}()
	var at []string
	select {
	case at = <-addresses:
	case err := <-ended:
		t.Fatal(err)
	}
	const operator, consent = 2, 3
	call := func(what string, want, api int, method, target, token, body string) object {
		t.Helper()
		r, _ := http.NewRequest(method, "http://"+at[api]+target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d: %s", what, resp.StatusCode, want, b)
		}
		var got object
		_ = json.Unmarshal(b, &got)
		return got
	}
	const read, write = consentScope + ".read", consentScope + ".write"
	console := e.signIn("relay-console", "boss", operatorScope+".read", operatorScope+".write")
	made := call("operator creates", 201, operator, "POST", "/v1/subscriptions", console.Access,
		`{"source":"`+source+`","subscriber":"lamp","subject":"`+ana+`","event_types":["*"],"endpoint":"https://lamp.example/hook","notice":{"app":"Lamp app","place":"Hall lamp","place_kind":"light","what":"That someone is home","when":"When the door opens","kept":"The lamp keeps nothing."}}`)
	if t.Failed() {
		t.Fatal(out.String())
	}
	item := "/v1/consents/" + strconv.Itoa(int(made["id"].(float64)))
	mine, theirs := e.signIn("relay-app", "ana", read, write), e.signIn("relay-app", "bo", read, write)
	grant := `{"consent":true,"revision":1}`
	call("another person", 404, consent, "PUT", item, theirs.Access, grant)
	if got := call("the person named", 200, consent, "PUT", item, mine.Access, grant); got["consent"] != true {
		t.Error("consent not recorded", got)
	}
	call("not an operator", 403, operator, "GET", "/v1/subscriptions", e.signIn("relay-console", "ana", operatorScope+".read").Access, "")
	call("operator's token for consent", 401, consent, "GET", "/v1/consents", console.Access, "")
	call("person's token for operators", 401, operator, "GET", "/v1/subscriptions", mine.Access, "")
	call("ID token", 401, consent, "GET", "/v1/consents", mine.ID, "")
	call("sign-in without permission", 401, consent, "GET", "/v1/consents", e.signIn("relay-app", "ana").Access, "")
	call("read token for a change", 403, consent, "DELETE", "/v1/consents", e.signIn("relay-app", "ana", read).Access, "")

	// Revoking, signing out and disabling an account each stop the next call.
	revoked := e.signIn("relay-app", "ana", read)
	call("before revoking", 200, consent, "GET", "/v1/consents", revoked.Access, "")
	e.form(e.client, issuer+"/protocol/openid-connect/revoke", 200, url.Values{"client_id": {"relay-app"}, "token": {revoked.Access}, "token_type_hint": {"access_token"}})
	call("revoked", 401, consent, "GET", "/v1/consents", revoked.Access, "")
	call("before signing out", 200, consent, "GET", "/v1/consents", theirs.Access, "")
	bo := e.user("bo")
	e.admin("POST", "/family/users/"+bo["id"].(string)+"/logout", 204, object{})
	call("signed out", 401, consent, "GET", "/v1/consents", theirs.Access, "")
	theirs = e.signIn("relay-app", "bo", read)
	call("signed in again", 200, consent, "GET", "/v1/consents", theirs.Access, "")
	bo["enabled"] = false
	e.admin("PUT", "/family/users/"+bo["id"].(string), 204, bo)
	call("disabled account", 401, consent, "GET", "/v1/consents", theirs.Access, "")
	if got := call("withdraw", 200, consent, "DELETE", "/v1/consents", mine.Access, ""); got["withdrawn"] != 1.0 {
		t.Error("consent not withdrawn", got)
	}

	// Without Identity nobody gets in, and Relay itself stays healthy.
	pgtest.Docker(t, "", "kill", e.id)
	call("Identity stopped", 503, consent, "GET", "/v1/consents", mine.Access, "")
	if resp, err := http.Get("http://" + at[1] + "/readyz"); err != nil || resp.StatusCode != 200 {
		t.Error("Relay depends on Identity", err)
	} else {
		resp.Body.Close()
	}
	stop()
	if err := <-ended; err != nil {
		t.Error(err)
	}
	for _, private := range []string{ana, boss, "eyJ", e.base, "example.invalid"} {
		if strings.Contains(out.String(), private) {
			t.Error("log discloses", private)
		}
	}
}
