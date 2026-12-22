// Package pgstore connects ingress to the relay PostgreSQL schema through
// database/sql. It imports no driver: the operator's program supplies one whose
// errors expose SQLState() string, such as pgx.
package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/GoreeCloud/relay/ingress"
)

// Store publishes with the database login of its pool. The schema derives the
// source and tenant from that login, so a pool must never serve two publishers.
type Store struct{ db *sql.DB }

var _ ingress.Acceptor = (*Store)(nil)

// New wraps a pool opened with a dedicated publisher login.
func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("pgstore: nil database")
	}
	return &Store{db}, nil
}

// Accept returns nil only after commit. If the connection fails during commit
// the outcome is unknown; resending the same bytes resolves it as a duplicate.
func (s *Store) Accept(ctx context.Context, source string, body []byte) (ingress.Acceptance, error) {
	// Explicit, because a role or server default may differ and publish refuses
	// every other level.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ingress.Acceptance{}, fmt.Errorf("pgstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var a ingress.Acceptance
	err = tx.QueryRowContext(ctx, "SELECT event_id, duplicate FROM relay.publish($1::text, $2::bytea)", source, body).
		Scan(&a.ID, &a.Duplicate)
	if err != nil {
		return ingress.Acceptance{}, classify(err)
	}
	if err = tx.Commit(); err != nil {
		return ingress.Acceptance{}, fmt.Errorf("pgstore: commit: %w", err)
	}
	return a, nil
}

func classify(err error) error {
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		switch state.SQLState() {
		case "42501":
			return ingress.ErrDenied
		case "22023":
			return ingress.ErrInvalid
		case "23505":
			return ingress.ErrConflict
		case "54000":
			return ingress.ErrQuota
		}
	}
	return fmt.Errorf("pgstore: publish: %w", err)
}
