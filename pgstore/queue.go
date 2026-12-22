package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/GoreeCloud/relay/outbound"
)

// Queue is the worker side of the schema for one tenant. Its pool must use a
// dedicated worker login. Every call commits before returning, so no lock is
// held while a request is sent.
type Queue struct {
	db     *sql.DB
	tenant string
}

var _ outbound.Queue = (*Queue)(nil)

// NewQueue wraps a pool opened with a dedicated worker login.
func NewQueue(db *sql.DB, tenant string) (*Queue, error) {
	if db == nil || tenant == "" {
		return nil, errors.New("pgstore: missing database or tenant")
	}
	return &Queue{db, tenant}, nil
}

// row runs one statement at READ COMMITTED and reports whether it returned a row.
func (q *Queue) row(ctx context.Context, what, query string, args []any, dest ...any) (bool, error) {
	tx, err := q.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, fmt.Errorf("pgstore: %s: %w", what, err)
	}
	defer func() { _ = tx.Rollback() }()
	err = tx.QueryRowContext(ctx, query, args...).Scan(dest...)
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("pgstore: %s: %w", what, err)
	}
	if err = tx.Commit(); err != nil {
		return false, fmt.Errorf("pgstore: %s: %w", what, err)
	}
	return found, nil
}

func seconds(d time.Duration) int { return int((d + time.Second - 1) / time.Second) }

// Claim leases the next permitted delivery.
func (q *Queue) Claim(ctx context.Context, lease time.Duration) (c outbound.Claim, ok bool, err error) {
	ok, err = q.row(ctx, "claim", "SELECT delivery_id, generation, attempt, subscriber FROM relay.claim($1::text, $2::integer)",
		[]any{q.tenant, seconds(lease)}, &c.ID, &c.Generation, &c.Attempt, &c.Subscriber)
	return c, ok, err
}

// Prepare releases content if the lease and the subscription still allow it.
func (q *Queue) Prepare(ctx context.Context, c outbound.Claim) (o outbound.Content, ok bool, err error) {
	var ms int64
	ok, err = q.row(ctx, "prepare", "SELECT source, event_key, endpoint, body, remaining_ms FROM relay.prepare($1::text, $2::bigint, $3::bigint)",
		[]any{q.tenant, c.ID, c.Generation}, &o.Source, &o.EventID, &o.Endpoint, &o.Body, &ms)
	o.Remaining = time.Duration(ms) * time.Millisecond
	return o, ok, err
}

// Finish records the outcome. It fails if the lease has passed to another worker.
func (q *Queue) Finish(ctx context.Context, c outbound.Claim, o outbound.Outcome, retry time.Duration) error {
	var state string
	_, err := q.row(ctx, "finish", "SELECT relay.finish($1::text, $2::bigint, $3::bigint, $4::text, $5::integer)",
		[]any{q.tenant, c.ID, c.Generation, string(o), seconds(retry)}, &state)
	return err
}

// Reap closes a bounded batch of deliveries that can no longer be sent.
func (q *Queue) Reap(ctx context.Context) (n int, err error) {
	_, err = q.row(ctx, "reap", "SELECT relay.reap($1::text)", []any{q.tenant}, &n)
	return n, err
}
