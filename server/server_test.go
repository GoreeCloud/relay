package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GoreeCloud/relay"
	"github.com/GoreeCloud/relay/internal/pgtest"
)

const source = "urn:example:source"

type object = map[string]any

func put(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p+".new", []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p+".new", mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p+".new", p); err != nil { // replace whole, as secret managers do
		t.Fatal(err)
	}
	return p
}

func putJSON(t *testing.T, dir string, c object) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return put(t, dir, "relay.json", string(b), 0o644)
}

func secretKey(key []byte) string { return "whsec_" + base64.StdEncoding.EncodeToString(key) + "\n" }

func TestConfigurationIsChecked(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "key", secretKey(pgtest.Random(t)), 0o400)
	put(t, dir, "db", "host=/run/pg user=x", 0o440)
	base := func() object {
		return object{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0",
			"publishers": []object{{"name": "alpha", "source": source, "key_files": []string{"key"}, "database_url_file": "db"}},
			"tenants": []object{{"name": "a", "database_url_file": "db", "subscribers": object{
				"main": object{"key_files": []string{"key"}, "private_networks": []string{"10.0.0.0/8"}}}}}}
	}
	if err := checkConfig(putJSON(t, dir, base())); err != nil {
		t.Fatal(err)
	}
	put(t, dir, "readable", secretKey(pgtest.Random(t)), 0o444)
	put(t, dir, "writable", secretKey(pgtest.Random(t)), 0o460)
	put(t, dir, "raw", "not-a-key-SENTINEL", 0o400)
	put(t, dir, "empty", "\n", 0o400)
	put(t, dir, "plain", "postgres://user:SENTINEL@db.example/relay?sslmode=disable", 0o400)
	put(t, dir, "prefer", "postgres://user:SENTINEL@db.example/relay", 0o400)
	put(t, dir, "broken", "postgres://user:SENTINEL@db.example:port/relay", 0o400)
	put(t, dir, "verified", "postgres://user:SENTINEL@db.example/relay?sslmode=verify-full", 0o400)
	first := func(c object, list string) object { return c[list].([]object)[0] }
	for name, change := range map[string]func(object){
		"unknown field":         func(c object) { c["listne"] = "x" },
		"public without tls":    func(c object) { c["listen"] = "0.0.0.0:8080" },
		"all interfaces":        func(c object) { c["listen"] = ":8080" },
		"two tls choices":       func(c object) { c["behind_tls_proxy"] = true; c["tls"] = object{"cert_file": "x", "key_file": "key"} },
		"no publishers":         func(c object) { c["publishers"] = nil },
		"no health listener":    func(c object) { delete(c, "health_listen") },
		"rate":                  func(c object) { first(c, "publishers")["rate_per_minute"] = -1 },
		"repeated tenant":       func(c object) { c["tenants"] = append(c["tenants"].([]object), first(c, "tenants")) },
		"missing key":           func(c object) { first(c, "publishers")["key_files"] = []string{"absent"} },
		"key readable by all":   func(c object) { first(c, "publishers")["key_files"] = []string{"readable"} },
		"key writable by group": func(c object) { first(c, "publishers")["key_files"] = []string{"writable"} },
		"key format":            func(c object) { first(c, "publishers")["key_files"] = []string{"raw"} },
		"empty key":             func(c object) { first(c, "publishers")["key_files"] = []string{"empty"} },
		"directory as key":      func(c object) { first(c, "publishers")["key_files"] = []string{"."} },
		"plaintext database":    func(c object) { first(c, "tenants")["database_url_file"] = "plain" },
		"optional encryption":   func(c object) { first(c, "tenants")["database_url_file"] = "prefer" },
		"broken database":       func(c object) { first(c, "tenants")["database_url_file"] = "broken" },
	} {
		c := base()
		change(c)
		err := checkConfig(putJSON(t, dir, c))
		if err == nil {
			t.Error("accepted", name)
		} else if strings.Contains(err.Error(), "SENTINEL") {
			t.Error("error discloses a secret:", name)
		}
	}
	for name, change := range map[string]func(object){
		"proxy":             func(c object) { c["listen"] = ":8080"; c["behind_tls_proxy"] = true },
		"verified database": func(c object) { first(c, "tenants")["database_url_file"] = "verified" },
		"private network": func(c object) {
			first(c, "tenants")["database_url_file"] = "plain"
			c["allow_plaintext_database"] = true
		},
	} {
		c := base()
		change(c)
		if err := checkConfig(putJSON(t, dir, c)); err != nil {
			t.Error(name, err)
		}
	}
	put(t, dir, "relay.json", `{"listen":"127.0.0.1:0"} {}`, 0o644)
	if _, err := loadConfig(filepath.Join(dir, "relay.json")); err == nil {
		t.Error("accepted trailing data")
	}
}

func TestBucket(t *testing.T) {
	now := time.Now()
	b := newBucket(60)
	b.now, b.last = func() time.Time { return now }, now
	take := func() (n int) {
		for b.allow() {
			n++
		}
		return n
	}
	if n := take(); n != 6 {
		t.Error("burst", n)
	}
	now = now.Add(2500 * time.Millisecond)
	if n := take(); n != 2 {
		t.Error("refill", n)
	}
	now = now.Add(time.Hour)
	if n := take(); n != 6 {
		t.Error("refill is not capped", n)
	}
	now = now.Add(-time.Hour)
	if b.allow() {
		t.Error("clock moved back")
	}
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out waiting for", what)
}

func TestServer(t *testing.T) {
	db := pgtest.Start(t)
	dir := t.TempDir()
	keyA, keyB, keyOut := pgtest.Random(t), pgtest.Random(t), pgtest.Random(t)
	var received atomic.Int64
	hold := make(chan struct{})
	var holding atomic.Bool
	entered := make(chan struct{}, 1)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts, _ := strconv.ParseInt(r.Header.Get("Webhook-Timestamp"), 10, 64)
		if relay.Verify([][]byte{keyOut}, r.Header.Get("Webhook-Id"), ts, body, r.Header.Get("Webhook-Signature"), time.Now(), time.Minute) != nil {
			t.Error("unverifiable delivery")
		}
		if holding.Load() {
			entered <- struct{}{}
			<-hold
		}
		received.Add(1)
	}))
	defer receiver.Close()
	u, _ := url.Parse(receiver.URL)
	port, _ := strconv.Atoi(u.Port())
	put(t, dir, "ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: receiver.Certificate().Raw})), 0o644)
	put(t, dir, "a.key", secretKey(keyA), 0o400)
	put(t, dir, "out.key", secretKey(keyOut), 0o400)
	for _, login := range []string{"pub", "work", "keep", "postgres"} {
		put(t, dir, login+".db", db.URL(login), 0o400)
	}
	db.Admin(`CREATE ROLE pub LOGIN; CREATE ROLE work LOGIN; CREATE ROLE keep LOGIN;
GRANT relay_publisher TO pub; GRANT relay_worker TO work; GRANT relay_maintenance TO keep;
INSERT INTO relay.source_policy VALUES ('a','` + source + `',300,100);
INSERT INTO relay.publisher_grant VALUES ('pub','` + source + `','a',true);
INSERT INTO relay.worker_grant VALUES ('work','a',true);
INSERT INTO relay.subscription(tenant,source,subscriber,subject,event_types,endpoint,enabled,consent)
VALUES ('a','` + source + `','main','person','{*}','` + receiver.URL + `/hook',true,true);`)
	base := object{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0",
		"publishers": []object{{"name": "alpha", "source": source, "key_files": []string{"a.key"}, "database_url_file": "pub.db", "rate_per_minute": 300}},
		"tenants": []object{{"name": "a", "database_url_file": "work.db", "workers": 1, "subscribers": object{
			"main": object{"key_files": []string{"out.key"}, "ca_file": "ca.pem", "private_networks": []string{"127.0.0.1/32"}, "ports": []int{port}}}}},
		"maintenance": object{"database_url_file": "keep.db"}}

	// Unsafe logins are refused at start.
	discard := slog.New(slog.DiscardHandler)
	for name, change := range map[string]func(object){
		"superuser":  func(c object) { c["maintenance"] = object{"database_url_file": "postgres.db"} },
		"wrong role": func(c object) { c["maintenance"] = object{"database_url_file": "work.db"} },
		"shared login": func(c object) {
			c["publishers"] = append([]object{{"name": "beta", "source": source, "key_files": []string{"out.key"}, "database_url_file": "pub.db"}}, base["publishers"].([]object)...)
		},
	} {
		c := maps.Clone(base)
		change(c)
		if err := run(t.Context(), putJSON(t, dir, c), nil, discard, func(string, string) { t.Error("listening with", name) }); err == nil {
			t.Error("accepted", name)
		}
	}
	db.Admin("CREATE OR REPLACE FUNCTION relay.schema_version() RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT 999';")
	if err := run(t.Context(), putJSON(t, dir, base), nil, discard, func(string, string) {}); err == nil || !strings.Contains(err.Error(), "schema version") {
		t.Error("accepted another schema version", err)
	}
	db.Admin("CREATE OR REPLACE FUNCTION relay.schema_version() RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT 3';")

	path := putJSON(t, dir, base)
	var out buffer
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	reload, addresses, ended := make(chan os.Signal), make(chan [2]string, 1), make(chan error, 1)
	go func() {
		ended <- run(ctx, path, reload, slog.New(slog.NewJSONHandler(&out, nil)), func(a, b string) { addresses <- [2]string{a, b} })
	}()
	var at [2]string
	select {
	case at = <-addresses:
	case err := <-ended:
		t.Fatal(err)
	}
	send := func(key []byte, id string) int {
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
	probe := func(p string) int {
		resp, err := http.Get("http://" + at[1] + p)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	state := func(id string) string {
		return db.Admin("SELECT d.state||d.attempts FROM relay.delivery d JOIN relay.event e ON e.id=d.event_id WHERE e.event_key='" + id + "';")
	}

	// End to end.
	if c := send(keyA, "one"); c != 202 {
		t.Fatal(c)
	}
	until(t, "delivery", func() bool { return state("one") == "accepted1" })
	if probe("/healthz") != 200 || probe("/readyz") != 200 {
		t.Error("not healthy")
	}

	// Key rotation without a restart: both keys, then only the new one.
	reloadNow := func(want string) {
		t.Helper()
		before := strings.Count(out.String(), want)
		reload <- os.Interrupt
		until(t, want, func() bool { return strings.Count(out.String(), want) > before })
	}
	put(t, dir, "b.key", secretKey(keyB), 0o400)
	rotate := func(files ...string) {
		t.Helper()
		p := maps.Clone(base["publishers"].([]object)[0])
		p["key_files"] = files
		c := maps.Clone(base)
		c["publishers"] = []object{p}
		putJSON(t, dir, c)
	}
	rotate("a.key", "b.key")
	reloadNow(`"msg":"reloaded"`)
	if a, b := send(keyA, "both-a"), send(keyB, "both-b"); a != 202 || b != 202 {
		t.Error("rotation overlap", a, b)
	}
	rotate("b.key")
	reloadNow(`"msg":"reloaded"`)
	if a, b := send(keyA, "old"), send(keyB, "new"); a != 401 || b != 202 {
		t.Error("rotation end", a, b)
	}
	// A bad reload changes nothing.
	rotate("absent.key")
	reloadNow("reload failed")
	if c := send(keyB, "after-bad-reload"); c != 202 {
		t.Error("bad reload broke the server", c)
	}

	// Rate limit: 300 a minute allows a burst of 30, of which two are already used.
	limited := 0
	for i := range 45 {
		if send(keyB, "burst-"+strconv.Itoa(i)) == 429 {
			limited++
		}
	}
	if limited == 0 || limited > 17 {
		t.Error("rate limit", limited)
	}

	// Retention cleanup runs on its own login once a minute and at start.
	db.Admin("UPDATE relay.event SET accepted_at=now()-interval '3 days',expires_at=now()-interval '2 days',purge_at=now()-interval '1 day' WHERE event_key='one';")
	rotate("b.key")
	reloadNow(`"msg":"reloaded"`)
	until(t, "purge", func() bool { return db.Admin("SELECT count(*) FROM relay.event WHERE event_key='one';") == "0" })

	// Database outage and recovery. Drain first: a delivery interrupted by the
	// outage would correctly wait for its lease to end before it is repeated.
	drained := func() {
		t.Helper()
		until(t, "queue empty", func() bool {
			return db.Admin("SELECT count(*) FROM relay.delivery WHERE state IN ('pending','retry','leased');") == "0"
		})
	}
	drained()
	pgtest.Docker(t, "", "kill", "--signal", "KILL", db.ID)
	until(t, "not ready", func() bool { return probe("/readyz") == 503 })
	if probe("/healthz") != 200 {
		t.Error("process reported dead during a database outage")
	}
	if c := send(keyB, "during-outage"); c != 503 {
		t.Error("outage", c)
	}
	pgtest.Docker(t, "", "start", db.ID)
	db.Ready()
	until(t, "ready again", func() bool { return probe("/readyz") == 200 })
	until(t, "accepted again", func() bool { return send(keyB, "during-outage") == 202 })
	drained()

	// Shutdown lets a delivery in progress finish and records its real result.
	holding.Store(true)
	if c := send(keyB, "last"); c != 202 {
		t.Fatal(c)
	}
	<-entered
	stop()
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-ended:
		t.Fatal("stopped with a delivery in progress", err)
	default:
	}
	close(hold)
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(25 * time.Second):
		t.Fatal("did not stop")
	}
	if s := state("last"); s != "accepted1" {
		t.Error("delivery during shutdown", s)
	}
	logs := out.String()
	for _, private := range []string{base64.StdEncoding.EncodeToString(keyB), db.Dir, "during-outage", "example.created", receiver.URL} {
		if strings.Contains(logs, private) {
			t.Error("log discloses", private)
		}
	}
	if !strings.Contains(logs, `"publisher":"alpha","outcome":"accepted"`) || !strings.Contains(logs, `"subscriber":"main","outcome":"accepted"`) {
		t.Error("log lacks outcomes")
	}
}
