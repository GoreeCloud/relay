package e2e

import (
	"context"
	"crypto/x509"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/relay"
	"github.com/GoreeCloud/relay/internal/pgtest"
	"github.com/GoreeCloud/relay/outbound"
	"github.com/GoreeCloud/relay/pgstore"
)

// receiver is an independent subscriber that verifies every request.
type receiver struct {
	mu     sync.Mutex
	key    []byte
	status []int // next responses; 204 once empty
	got    map[string]int
	bad    int
}

func (v *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	ts, _ := strconv.ParseInt(r.Header.Get("Webhook-Timestamp"), 10, 64)
	message := r.Header.Get("Webhook-Id")
	v.mu.Lock()
	defer v.mu.Unlock()
	event, err := relay.ValidateEvent(body)
	if err != nil || message != outbound.MessageID(event.Source, event.ID) ||
		relay.Verify([][]byte{v.key}, message, ts, body, r.Header.Get("Webhook-Signature"), time.Now(), time.Minute) != nil {
		v.bad++
	}
	v.got[event.ID]++
	code := http.StatusNoContent
	if len(v.status) > 0 {
		code, v.status = v.status[0], v.status[1:]
	}
	w.WriteHeader(code)
}

func (v *receiver) count(id string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.got[id]
}

// hooked lets a test act between the worker's steps.
type hooked struct {
	outbound.Queue
	claimed func()
	lose    bool
}

func (h *hooked) Claim(ctx context.Context, lease time.Duration) (outbound.Claim, bool, error) {
	c, ok, err := h.Queue.Claim(ctx, lease)
	if ok && h.claimed != nil {
		h.claimed()
	}
	return c, ok, err
}

func (h *hooked) Finish(ctx context.Context, c outbound.Claim, o outbound.Outcome, d time.Duration) error {
	if h.lose {
		return nil // as if the worker crashed after sending
	}
	return h.Queue.Finish(ctx, c, o, d)
}

func TestDeliveryToSubscribers(t *testing.T) {
	f := pgtest.Start(t)
	mainServer, quiet := &receiver{key: pgtest.Random(t), got: map[string]int{}}, &receiver{key: pgtest.Random(t), got: map[string]int{}}
	serve := func(v *receiver) (string, outbound.Target) {
		s := httptest.NewTLSServer(v)
		t.Cleanup(s.Close)
		u, err := url.Parse(s.URL)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(s.Certificate())
		return s.URL + "/hook", outbound.Target{Keys: [][]byte{v.key}, Roots: roots, Ports: []uint16{uint16(port)},
			Private: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	}
	mainURL, mainTarget := serve(mainServer)
	quietURL, quietTarget := serve(quiet)
	f.Admin(`CREATE ROLE pub LOGIN; CREATE ROLE work LOGIN; GRANT relay_publisher TO pub; GRANT relay_worker TO work;
ALTER ROLE work SET default_transaction_isolation = 'serializable';
INSERT INTO relay.source_policy VALUES ('a','` + source + `',300,100);
INSERT INTO relay.publisher_grant VALUES ('pub','` + source + `','a',true);
INSERT INTO relay.worker_grant VALUES ('work','a',true);
INSERT INTO relay.subscription(tenant,source,subscriber,subject,event_types,endpoint,enabled,consent) VALUES
 ('a','` + source + `','main','person','{example.created}','` + mainURL + `',true,true),
 ('a','` + source + `','quiet','person','{*}','` + quietURL + `',true,false);`)
	open := func(user string) *sql.DB {
		db, err := sql.Open("pgx", f.URL(user))
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(8)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	store, err := pgstore.New(open("pub"))
	if err != nil {
		t.Fatal(err)
	}
	queue, err := pgstore.NewQueue(open("work"), "a")
	if err != nil {
		t.Fatal(err)
	}
	publish := func(id string) {
		t.Helper()
		body := `{"specversion":"1.0","source":"` + source + `","id":"` + id + `","type":"example.created"}`
		if _, err := store.Accept(t.Context(), source, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	worker := func(q outbound.Queue, main outbound.Target, lease time.Duration) *outbound.Worker {
		t.Helper()
		w, err := outbound.New(q, map[string]outbound.Target{"main": main, "quiet": quietTarget},
			outbound.Options{Lease: lease, Timeout: lease / 2})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	once := func(w *outbound.Worker, want bool) {
		t.Helper()
		if worked, err := w.RunOnce(t.Context()); worked != want || err != nil {
			t.Fatal(worked, err)
		}
	}
	state := func(id, want string) {
		t.Helper()
		got := f.Admin("SELECT string_agg(d.state||d.attempts,' ') FROM relay.delivery d JOIN relay.event e ON e.id=d.event_id WHERE e.event_key='" + id + "';")
		if got != want {
			t.Errorf("%s: got %q, want %q", id, got, want)
		}
	}
	normal := worker(queue, mainTarget, 20*time.Second)

	mainServer.status = []int{503}
	publish("one")
	once(normal, true)
	state("one", "retry1")
	once(normal, false) // not due yet
	f.Admin("UPDATE relay.delivery SET available_at=now() WHERE state='retry';")
	once(normal, true)
	state("one", "accepted2")

	// Consent withdrawn while the worker already holds the lease.
	publish("withdrawn")
	once(worker(&hooked{Queue: queue, claimed: func() {
		f.Admin("UPDATE relay.subscription SET consent=false WHERE subscriber='main';")
	}}, mainTarget, 20*time.Second), true)
	state("withdrawn", "withdrawn1")
	f.Admin("UPDATE relay.subscription SET consent=true WHERE subscriber='main';")
	once(normal, false)
	if n := mainServer.count("withdrawn"); n != 0 {
		t.Error("sent after withdrawal", n)
	}

	// Result lost after sending: repeated with the same ID, so receivers can deduplicate.
	publish("crash")
	once(worker(&hooked{Queue: queue, lose: true}, mainTarget, 2*time.Second), true)
	time.Sleep(2100 * time.Millisecond)
	once(normal, true)
	state("crash", "accepted2")
	if n := mainServer.count("crash"); n != 2 {
		t.Error("crash repeat", n)
	}

	// The private network stays closed unless the operator opened it.
	closed := mainTarget
	closed.Private = nil
	publish("closed")
	once(worker(queue, closed, 20*time.Second), true)
	state("closed", "failed1")

	// Several workers, each delivery once.
	const n = 20
	for i := range n {
		publish("many-" + strconv.Itoa(i))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			normal.Run(ctx, 100*time.Millisecond, func(err error) { t.Error(err) })
		})
	}
	for ctx.Err() == nil && f.Admin("SELECT count(*) FROM relay.delivery WHERE state IN ('pending','retry','leased');") != "0" {
		time.Sleep(100 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	for i := range n {
		if c := mainServer.count("many-" + strconv.Itoa(i)); c != 1 {
			t.Error("many", i, c)
		}
	}
	if mainServer.bad != 0 || mainServer.count("closed") != 0 || len(quiet.got) != 0 {
		t.Error("unverifiable, refused or unconsented delivery:", mainServer.bad, mainServer.count("closed"), quiet.got)
	}
}
