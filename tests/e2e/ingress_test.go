// Package e2e sends real HTTP requests through ingress and pgstore into a
// disposable PostgreSQL container. It is a separate module so that the pgx
// driver never becomes a dependency of the library.
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/relay"
	"github.com/GoreeCloud/relay/ingress"
	"github.com/GoreeCloud/relay/pgstore"
	_ "github.com/jackc/pgx/v5/stdlib"
)

const source = "urn:example:source"

func docker(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v: %s", args[0], err, out)
	}
	return strings.TrimSpace(string(out))
}

func random(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// fixture is one disposable database with the schema loaded.
type fixture struct {
	dir, id string
	ready   func()
	admin   func(string) string
}

func database(t *testing.T) fixture {
	t.Helper()
	image := os.Getenv("RELAY_E2E_IMAGE")
	if !strings.HasPrefix(image, "postgres@sha256:") {
		t.Skip("set RELAY_E2E_IMAGE to a pinned postgres@sha256 image")
	}
	// Socket directory only; the container has no network and no other mount.
	dir, err := os.MkdirTemp("", "relay-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error("socket directory not removed:", err)
		}
	})
	if err = os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	id := docker(t, "", "run", "-d", "--pull=never", "--name", "relay-e2e-"+hex.EncodeToString(random(t)[:6]),
		"--label", "org.goreecloud.fixture=relay", "--network", "none", "--memory", "256m", "--cpus", "1",
		"--pids-limit", "128", "-v", dir+":/var/run/postgresql", "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
		image, "-c", "listen_addresses=", "-c", "max_connections=40")
	t.Cleanup(func() {
		// The image takes ownership of the socket directory; hand it back first.
		owner := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
		_ = exec.Command("docker", "exec", "-u", "0", id, "chown", owner, "/var/run/postgresql").Run()
		docker(t, "", "rm", "-f", "-v", id)
	})
	ready := func() {
		t.Helper()
		for range 100 {
			// The image starts a temporary server first; wait for the final one.
			if exec.Command("docker", "exec", id, "sh", "-c",
				`test "$(cat /proc/1/comm)" = postgres && psql -XqAt -U postgres -c 'SELECT 1'`).Run() == nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatal("PostgreSQL did not become ready")
	}
	ready()
	admin := func(q string) string {
		t.Helper()
		return docker(t, q, "exec", "-i", id, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres")
	}
	schema, err := os.ReadFile(filepath.Join("..", "..", "storage", "postgres", "001-foundation.sql"))
	if err != nil {
		t.Fatal(err)
	}
	admin(`CREATE ROLE relay_owner NOLOGIN; CREATE ROLE relay_publisher NOLOGIN; CREATE ROLE relay_worker NOLOGIN;
GRANT CREATE ON DATABASE postgres TO relay_owner;`)
	admin("SET ROLE relay_owner;\n" + string(schema))
	return fixture{dir, id, ready, admin}
}

func TestIngressToPostgres(t *testing.T) {
	f := database(t)
	dir, id, ready, admin := f.dir, f.id, f.ready, f.admin
	admin(`CREATE ROLE pub_a LOGIN; CREATE ROLE pub_b LOGIN; GRANT relay_publisher TO pub_a, pub_b;
ALTER ROLE pub_a SET default_transaction_isolation = 'repeatable read';`)
	admin(`INSERT INTO relay.source_policy VALUES ('a','` + source + `',300,5),('b','` + source + `',300,5);
INSERT INTO relay.publisher_grant VALUES ('pub_a','` + source + `','a',true),('pub_b','` + source + `','b',true);
INSERT INTO relay.subscription(tenant,source,subscriber,event_types,endpoint,enabled,consent)
SELECT t,'` + source + `','main','{*}','https://main.example/hook',true,true FROM unnest(ARRAY['a','b']) t;`)

	open := func(user string) *pgstore.Store {
		t.Helper()
		db, err := sql.Open("pgx", "host="+dir+" user="+user+" dbname=postgres sslmode=disable")
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(8)
		t.Cleanup(func() { _ = db.Close() })
		s, err := pgstore.New(db)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	keyA, keyB := random(t), random(t)
	h, err := ingress.New([]ingress.Publisher{
		{Name: "alpha", Source: source, Keys: [][]byte{keyA}, Acceptor: open("pub_a")},
		{Name: "beta", Source: source, Keys: [][]byte{keyB}, Acceptor: open("pub_b")},
	}, ingress.Options{MaxInFlight: 32})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	send := func(publisher string, key []byte, event, data string) string {
		body := []byte(`{"specversion":"1.0","source":"` + source + `","id":"` + event + `","type":"example.created","data":"` + data + `"}`)
		ts := time.Now().Unix()
		sig, err := relay.Sign(key, event, ts, body)
		if err != nil {
			return err.Error()
		}
		r, err := http.NewRequest("POST", server.URL+"/v1/publishers/"+publisher+"/events", bytes.NewReader(body))
		if err != nil {
			return err.Error()
		}
		r.Header.Set("Content-Type", "application/cloudevents+json")
		r.Header.Set("Webhook-Id", event)
		r.Header.Set("Webhook-Timestamp", strconv.FormatInt(ts, 10))
		r.Header.Set("Webhook-Signature", sig)
		resp, err := server.Client().Do(r)
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		var reply struct{ Status string }
		if err = json.NewDecoder(resp.Body).Decode(&reply); err != nil {
			return err.Error()
		}
		return strconv.Itoa(resp.StatusCode) + " " + reply.Status
	}
	expect := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: got %q, want %q", what, got, want)
		}
	}
	count := func(where string) string {
		t.Helper()
		return admin("SELECT count(*) FROM relay.event e JOIN relay.delivery d ON d.event_id=e.id WHERE " + where + ";")
	}

	// pub_a's role default is REPEATABLE READ, which the schema refuses, so this
	// also proves that pgstore sets the isolation level itself.
	expect("first", send("alpha", keyA, "one", "x"), "202 accepted")
	expect("resend", send("alpha", keyA, "one", "x"), "202 duplicate")
	expect("changed bytes", send("alpha", keyA, "one", "y"), "409 identity_conflict")
	expect("same source and id, other tenant", send("beta", keyB, "one", "y"), "202 accepted")
	expect("tenants are separate", count("e.event_key='one'"), "2")
	expect("key of the other tenant", send("beta", keyA, "two", "x"), "401 unauthorized")
	expect("nothing stored", count("e.event_key='two'"), "0")

	results := make([]string, 16)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() { results[i] = send("alpha", keyA, "race", "x") })
	}
	wg.Wait()
	accepted := 0
	for _, r := range results {
		if r == "202 accepted" {
			accepted++
		} else if r != "202 duplicate" {
			t.Error("concurrent resend:", r)
		}
	}
	if accepted != 1 || count("e.event_key='race'") != "1" {
		t.Error("concurrent resend stored more than once:", results)
	}

	admin("UPDATE relay.publisher_grant SET enabled=false WHERE principal='pub_a';")
	expect("revoked grant", send("alpha", keyA, "three", "x"), "403 source_denied")
	admin("UPDATE relay.publisher_grant SET enabled=true WHERE principal='pub_a';")

	docker(t, "", "kill", "--signal", "KILL", id)
	expect("database down", send("alpha", keyA, "outage", "x"), "503 unavailable")
	docker(t, "", "start", id)
	ready()
	// Pooled connections died with the server; a sender retries a 503.
	got := ""
	for range 10 {
		if got = send("alpha", keyA, "outage", "x"); !strings.HasPrefix(got, "503") {
			break
		}
	}
	expect("retry after outage", got, "202 accepted")
	expect("survived restart", send("alpha", keyA, "one", "x"), "202 duplicate")

	expect("fourth", send("alpha", keyA, "four", "x"), "202 accepted")
	expect("fifth", send("alpha", keyA, "five", "x"), "202 accepted")
	expect("over quota", send("alpha", keyA, "six", "x"), "429 quota_exhausted")
	expect("quota is per tenant", send("beta", keyB, "six", "x"), "202 accepted")
}
