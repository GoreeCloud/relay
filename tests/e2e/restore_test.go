package e2e

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GoreeCloud/relay/ingress"
	"github.com/GoreeCloud/relay/internal/pgtest"
	"github.com/GoreeCloud/relay/outbound"
	"github.com/GoreeCloud/relay/pgstore"
)

// A backup taken before consent was withdrawn must not bring that consent, or
// anything waiting under it, back to life in the restored database.
func TestRestoreFromBackup(t *testing.T) {
	const logins = "CREATE ROLE pub LOGIN; CREATE ROLE work LOGIN; GRANT relay_publisher TO pub; GRANT relay_worker TO work;"
	connect := func(d *pgtest.DB) (*pgstore.Store, *pgstore.Queue) {
		t.Helper()
		open := func(login string) *sql.DB {
			db, err := sql.Open("pgx", d.URL(login))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			return db
		}
		s, err := pgstore.New(open("pub"))
		if err != nil {
			t.Fatal(err)
		}
		q, err := pgstore.NewQueue(open("work"), "a")
		if err != nil {
			t.Fatal(err)
		}
		return s, q
	}
	event := func(id string) []byte {
		return []byte(`{"specversion":"1.0","source":"` + source + `","id":"` + id + `","type":"example.created"}`)
	}
	ctx := context.Background()

	live := pgtest.Empty(t)
	live.Admin(logins) // logins first, as in a normal installation
	live.Install()
	live.Admin(`
INSERT INTO relay.source_policy VALUES ('a','` + source + `',300,100);
INSERT INTO relay.publisher_grant VALUES ('pub','` + source + `','a',true);
INSERT INTO relay.worker_grant VALUES ('work','a',true);
INSERT INTO relay.subscription(tenant,source,subscriber,subject,event_types,endpoint,enabled,consent)
VALUES ('a','` + source + `','main','person','{*}','https://main.example/hook',true,true);`)
	store, queue := connect(live)
	for _, id := range []string{"done", "waiting"} {
		if _, err := store.Accept(ctx, source, event(id)); err != nil {
			t.Fatal(err)
		}
	}
	c, ok, err := queue.Claim(ctx, time.Minute)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err = queue.Finish(ctx, c, outbound.Accepted, time.Second); err != nil {
		t.Fatal(err)
	}
	backup := pgtest.Docker(t, "", "exec", live.ID, "pg_dump", "-U", "postgres", "-n", "relay", "postgres")
	live.Admin("UPDATE relay.subscription SET consent=false;") // after the backup

	restored := pgtest.Empty(t)
	restored.Admin(logins)
	restored.Admin(backup)
	store, queue = connect(restored)
	// Shows why the lock-down is needed: the backup still claims consent, and a
	// cluster built in the same order repeats the login OIDs.
	if s := restored.Admin("SELECT enabled AND consent FROM relay.subscription;"); s != "t" {
		t.Error("fixture no longer shows the hazard", s)
	}
	if s := restored.Admin("SELECT g.principal_oid=r.oid FROM relay.worker_grant g JOIN pg_roles r ON r.rolname=g.principal;"); s != "t" {
		t.Error("login OIDs differ; the coincidence is no longer shown", s)
	}

	script, err := os.ReadFile(filepath.Join(pgtest.Root(), "storage", "postgres", "after-restore.sql"))
	if err != nil {
		t.Fatal(err)
	}
	restored.Admin("SET ROLE relay_owner;\n" + string(script))
	if _, err = store.Accept(ctx, source, event("new")); !errors.Is(err, ingress.ErrDenied) {
		t.Error("publisher still admitted", err)
	}
	if _, _, err = queue.Claim(ctx, time.Minute); err == nil {
		t.Error("worker still admitted")
	}

	// Access is granted again; the old delivery stays closed even once consent and
	// the subscription are back on.
	restored.Admin(`DELETE FROM relay.publisher_grant; DELETE FROM relay.worker_grant;
INSERT INTO relay.publisher_grant VALUES ('pub','` + source + `','a',true);
INSERT INTO relay.worker_grant VALUES ('work','a',true);
UPDATE relay.subscription SET enabled=true;`)
	if _, ok, err = queue.Claim(ctx, time.Minute); ok || err != nil {
		t.Error("delivery from the backup was revived", ok, err)
	}
	if n, err := queue.Reap(ctx); n != 1 || err != nil {
		t.Error("reap", n, err)
	}
	if s := restored.Admin("SELECT string_agg(e.event_key||'='||d.state,' ' ORDER BY e.id) FROM relay.delivery d JOIN relay.event e ON e.id=d.event_id;"); s != "done=accepted waiting=withdrawn" {
		t.Error(s)
	}
	// Events, deduplication and the decision record survive, and new work flows.
	if a, err := store.Accept(ctx, source, event("done")); err != nil || !a.Duplicate {
		t.Error("deduplication lost", a, err)
	}
	if s := restored.Admin("SELECT string_agg(action||revision,' ' ORDER BY id) FROM relay.subscription_history;"); s != "created1 changed2 changed3" {
		t.Error("history", s)
	}
	if _, err = store.Accept(ctx, source, event("new")); err != nil {
		t.Error(err)
	}
	if c, ok, err = queue.Claim(ctx, time.Minute); !ok || err != nil {
		t.Fatal("no new delivery", ok, err)
	}
	if content, ok, err := queue.Prepare(ctx, c); !ok || err != nil || content.EventID != "new" {
		t.Error(content.EventID, ok, err)
	}
}
