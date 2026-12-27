package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/GoreeCloud/relay/ingress"
	"github.com/GoreeCloud/relay/manage"
	"github.com/GoreeCloud/relay/outbound"
	"github.com/GoreeCloud/relay/pgstore"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

const schemaVersion = 4

// runtime is everything built from one reading of the configuration. A reload
// builds a complete new one before the old one is retired.
type runtime struct {
	handlers [3]http.Handler // events, operators, consent; nil means off
	cert     *tls.Certificate
	pools    []*sql.DB
	loops    []func(context.Context)
	stop     context.CancelFunc
	running  sync.WaitGroup
	requests sync.WaitGroup
}

// describe reduces a database error to what is safe to log. Driver messages can
// include addresses, login names and values.
func describe(err error) string {
	var pg *pgconn.PgError
	switch {
	case errors.As(err, &pg):
		return "database refused the operation (SQLSTATE " + pg.Code + ")"
	case errors.Is(err, context.DeadlineExceeded):
		return "database timed out"
	default:
		return "database unavailable"
	}
}

// errLogin is a permanent configuration fault, unlike a database still starting.
type errLogin struct{ text string }

func (e errLogin) Error() string { return e.text }

func checkLogin(ctx context.Context, db *sql.DB, group string) (string, error) {
	var login string
	var elevated, member bool
	err := db.QueryRowContext(ctx, `SELECT session_user, r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb,
 pg_has_role(session_user, $1, 'member') FROM pg_roles r WHERE r.rolname = session_user`, group).Scan(&login, &elevated, &member)
	if err != nil {
		return "", err
	}
	if elevated || !member {
		return "", errLogin{"needs an unprivileged login that is a member of " + group}
	}
	var version int
	if err = db.QueryRowContext(ctx, "SELECT relay.schema_version()").Scan(&version); err != nil {
		return "", err
	}
	if version != schemaVersion {
		return "", errLogin{fmt.Sprintf("schema version is %d, this program needs %d", version, schemaVersion)}
	}
	return login, nil
}

// open connects and verifies a login, waiting for a database that is starting.
func (r *runtime) open(ctx context.Context, c *config, what, file, group string, size int, logins map[string]string) (*sql.DB, error) {
	dc, err := c.database(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	db := stdlib.OpenDB(*dc)
	db.SetMaxOpenConns(size)
	db.SetMaxIdleConns(size)
	db.SetConnMaxIdleTime(5 * time.Minute)
	db.SetConnMaxLifetime(time.Hour)
	r.pools = append(r.pools, db)
	for {
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		login, err := checkLogin(attempt, db, group)
		cancel()
		var fatal errLogin
		if errors.As(err, &fatal) {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		if err == nil {
			// Scope comes from the login, so sharing one would merge two scopes.
			if other := logins[login]; other != "" {
				return nil, fmt.Errorf("%s: uses the same database login as %s", what, other)
			}
			logins[login] = what
			return db, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%s: %s", what, describe(err))
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func build(ctx context.Context, c *config, log *slog.Logger) (r *runtime, err error) {
	r = &runtime{}
	defer func() {
		if err != nil {
			r.closePools()
		}
	}()
	if r.cert, err = c.certificate(); err != nil {
		return r, err
	}
	logins := map[string]string{}
	publishers := make([]ingress.Publisher, len(c.Publishers))
	for i, p := range c.Publishers {
		what := fmt.Sprintf("publisher %q", p.Name)
		keys, err := c.keys(p.KeyFiles)
		if err != nil {
			return r, fmt.Errorf("%s: %w", what, err)
		}
		db, err := r.open(ctx, c, what, p.DatabaseURLFile, "relay_publisher", 8, logins)
		if err != nil {
			return r, err
		}
		store, err := pgstore.New(db)
		if err != nil {
			return r, err
		}
		publishers[i] = ingress.Publisher{Name: p.Name, Source: p.Source, Keys: keys, Acceptor: store,
			Allow: newBucket(p.RatePerMinute).allow}
	}
	if r.handlers[0], err = ingress.New(publishers, ingress.Options{Observe: func(publisher, outcome string) {
		level := slog.LevelWarn
		if outcome == "accepted" || outcome == "duplicate" {
			level = slog.LevelInfo
		}
		log.Log(context.Background(), level, "request", "publisher", publisher, "outcome", outcome)
	}}); err != nil {
		return r, err
	}
	for _, t := range c.Tenants {
		what := fmt.Sprintf("tenant %q", t.Name)
		targets := map[string]outbound.Target{}
		for name, s := range t.Subscribers {
			keys, err := c.keys(s.KeyFiles)
			if err != nil {
				return r, fmt.Errorf("%s: subscriber %q: %w", what, name, err)
			}
			roots, err := c.roots(s.CAFile)
			if err != nil {
				return r, fmt.Errorf("%s: subscriber %q: %w", what, name, err)
			}
			targets[name] = outbound.Target{Keys: keys, Private: s.Private, Ports: s.Ports, Roots: roots}
		}
		db, err := r.open(ctx, c, what, t.DatabaseURLFile, "relay_worker", t.Workers+1, logins)
		if err != nil {
			return r, err
		}
		queue, err := pgstore.NewQueue(db, t.Name)
		if err != nil {
			return r, err
		}
		worker, err := outbound.New(queue, targets, outbound.Options{Observe: func(subscriber string, o outbound.Outcome, reason string) {
			level := slog.LevelWarn
			if o == outbound.Accepted {
				level = slog.LevelInfo
			}
			log.Log(context.Background(), level, "delivery", "tenant", t.Name, "subscriber", subscriber, "outcome", string(o), "reason", reason)
		}})
		if err != nil {
			return r, fmt.Errorf("%s: %w", what, err)
		}
		for range t.Workers {
			r.loops = append(r.loops, func(ctx context.Context) {
				worker.Run(ctx, time.Second, func(err error) { log.Error("worker", "tenant", t.Name, "error", describe(err)) })
			})
		}
	}
	if c.Maintenance != nil {
		db, err := r.open(ctx, c, "maintenance", c.Maintenance.DatabaseURLFile, "relay_maintenance", 1, logins)
		if err != nil {
			return r, err
		}
		r.loops = append(r.loops, func(ctx context.Context) { purge(ctx, db, log) })
	}
	return r, r.management(ctx, c, log, logins)
}

func (r *runtime) management(ctx context.Context, c *config, log *slog.Logger, logins map[string]string) error {
	operator, consent, err := c.identities(log)
	if err != nil {
		return err
	}
	if operator != nil {
		stores := operatorStores{}
		for _, o := range c.OperatorAPI.Operators {
			db, err := r.open(ctx, c, fmt.Sprintf("operator %q", o.Name), o.DatabaseURLFile, "relay_operator", 2, logins)
			if err != nil {
				return err
			}
			if stores[o.Subject], err = pgstore.NewOperator(db); err != nil {
				return err
			}
		}
		if r.handlers[1], err = manage.NewOperator(operatorCaller(operator, c.OperatorAPI.Operators), stores); err != nil {
			return err
		}
	}
	if consent != nil {
		db, err := r.open(ctx, c, "consent_api", c.ConsentAPI.DatabaseURLFile, "relay_consent", 4, logins)
		if err != nil {
			return err
		}
		store, err := pgstore.NewConsent(db)
		if err != nil {
			return err
		}
		if r.handlers[2], err = manage.NewConsent(consentCaller(consent, c.ConsentAPI.Tenant), store); err != nil {
			return err
		}
	}
	return nil
}

// purge removes events past retention, and decisions older than a year, once a
// minute in bounded batches.
func purge(ctx context.Context, db *sql.DB, log *slog.Logger) {
	for {
		total := 0
		for range 50 {
			var n int
			if err := db.QueryRowContext(ctx, "SELECT relay.purge_expired()").Scan(&n); err != nil {
				if ctx.Err() == nil {
					log.Error("purge", "error", describe(err))
				}
				break
			}
			if total += n; n < 100 {
				break
			}
		}
		var decisions int
		if err := db.QueryRowContext(ctx, "SELECT relay.purge_history()").Scan(&decisions); err != nil && ctx.Err() == nil {
			log.Error("purge", "error", describe(err))
		}
		if total > 0 || decisions > 0 {
			log.Info("purge", "events", total, "decisions", decisions)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

func (r *runtime) start() {
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	for _, loop := range r.loops {
		r.running.Go(func() { loop(ctx) })
	}
}

// retire stops taking new work, lets work in progress finish and disconnects.
func (r *runtime) retire() {
	r.stop()
	r.running.Wait()
	r.requests.Wait()
	r.closePools()
}

func (r *runtime) closePools() {
	for _, db := range r.pools {
		_ = db.Close()
	}
}

func (r *runtime) ready(ctx context.Context) error {
	for _, db := range r.pools {
		if err := db.PingContext(ctx); err != nil {
			return err
		}
	}
	return nil
}

// bucket allows a steady rate with a burst of one tenth of a minute's allowance.
type bucket struct {
	mu            sync.Mutex
	tokens, burst float64
	perSecond     float64
	last          time.Time
	now           func() time.Time
}

func newBucket(perMinute int) *bucket {
	burst := max(1, float64(perMinute)/10)
	return &bucket{tokens: burst, burst: burst, perSecond: float64(perMinute) / 60, last: time.Now(), now: time.Now}
}

func (b *bucket) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.tokens = min(b.burst, b.tokens+max(0, now.Sub(b.last).Seconds())*b.perSecond)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
