package pgstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/GoreeCloud/relay/manage"
)

// Operator manages one tenant's subscriptions. Its pool must use a dedicated
// login in relay_operator; that login can never turn consent on.
type Operator struct{ manager }

// Consent reads and records people's decisions. Its pool must use a dedicated
// login in relay_consent.
type Consent struct{ manager }

var (
	_ manage.OperatorStore = (*Operator)(nil)
	_ manage.ConsentStore  = (*Consent)(nil)
)

type manager struct{ db *sql.DB }

// NewOperator wraps a pool opened with an operator login.
func NewOperator(db *sql.DB) (*Operator, error) {
	if db == nil {
		return nil, errors.New("pgstore: nil database")
	}
	return &Operator{manager{db}}, nil
}

// NewConsent wraps a pool opened with a consent login.
func NewConsent(db *sql.DB) (*Consent, error) {
	if db == nil {
		return nil, errors.New("pgstore: nil database")
	}
	return &Consent{manager{db}}, nil
}

// query runs one statement at READ COMMITTED and scans every row before commit.
func (m manager) query(ctx context.Context, what, text string, args []any, each func(*sql.Rows) error) error {
	fail := func(err error) error { return fmt.Errorf("pgstore: %s: %w", what, decision(err)) }
	tx, err := m.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fail(err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, text, args...)
	if err != nil {
		return fail(err)
	}
	defer rows.Close()
	for rows.Next() {
		if err = each(rows); err != nil {
			return fail(err)
		}
	}
	if err = rows.Err(); err != nil {
		return fail(err)
	}
	rows.Close()
	if err = tx.Commit(); err != nil {
		return fail(err)
	}
	return nil
}

func decision(err error) error {
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		switch state.SQLState() {
		case "42501":
			return manage.ErrDenied
		case "P0002":
			return manage.ErrNotFound
		case "RLY01":
			return manage.ErrChanged
		case "RLY02":
			return manage.ErrUndescribed
		case "23505":
			return manage.ErrExists
		case "54000":
			return manage.ErrLimit
		case "22023", "23502", "23503", "23514":
			return manage.ErrInvalid
		}
	}
	return err
}

// types carries an event type list as JSON, so that no driver needs to support
// PostgreSQL arrays.
type types struct{ to *[]string }

func (t types) Scan(v any) error {
	switch v := v.(type) {
	case string:
		return json.Unmarshal([]byte(v), t.to)
	case []byte:
		return json.Unmarshal(v, t.to)
	}
	return fmt.Errorf("unexpected %T", v)
}

func encode(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// notice reads a description. An empty object leaves every field empty.
type notice struct{ to *manage.Notice }

func (n notice) Scan(v any) error {
	switch v := v.(type) {
	case string:
		return json.Unmarshal([]byte(v), n.to)
	case []byte:
		return json.Unmarshal(v, n.to)
	}
	return fmt.Errorf("unexpected %T", v)
}

const fromJSON = "ARRAY(SELECT jsonb_array_elements_text($%d::jsonb))"

// Subscriptions lists a page after the given ID.
func (o *Operator) Subscriptions(ctx context.Context, a manage.Actor, after int64, limit int) (out []manage.Subscription, err error) {
	err = o.query(ctx, "list", `SELECT id, source, subscriber, subject, to_json(event_types)::text, endpoint, max_in_flight, enabled, consent, revision, notice::text
 FROM relay.operator_list($1::text, $2::bigint, $3::integer)`, []any{a.Tenant, after, limit}, func(r *sql.Rows) error {
		var s manage.Subscription
		err := r.Scan(&s.ID, &s.Source, &s.Subscriber, &s.Subject, types{&s.EventTypes}, &s.Endpoint, &s.MaxInFlight, &s.Enabled, &s.Consent, &s.Revision, notice{&s.Notice})
		out = append(out, s)
		return err
	})
	return out, err
}

// Create adds a subscription, switched off and without consent.
func (o *Operator) Create(ctx context.Context, a manage.Actor, s manage.Subscription) (id, revision int64, err error) {
	err = o.query(ctx, "create", "SELECT id, revision FROM relay.operator_create($1::text, $2::text, $3::text, $4::text, "+
		fmt.Sprintf(fromJSON, 5)+", $6::text, $7::integer, $8::text::jsonb)",
		[]any{a.Tenant, s.Source, s.Subscriber, s.Subject, encode(s.EventTypes), s.Endpoint, s.MaxInFlight, encode(s.Notice)},
		func(r *sql.Rows) error { return r.Scan(&id, &revision) })
	return id, revision, err
}

// Update replaces the settings of a subscription last seen at s.Revision.
func (o *Operator) Update(ctx context.Context, a manage.Actor, s manage.Subscription) (revision int64, consent bool, err error) {
	err = o.query(ctx, "update", "SELECT revision, consent FROM relay.operator_update($1::text, $2::bigint, $3::bigint, $4::text, "+
		fmt.Sprintf(fromJSON, 5)+", $6::text, $7::integer, $8::text::jsonb)",
		[]any{a.Tenant, s.ID, s.Revision, s.Subject, encode(s.EventTypes), s.Endpoint, s.MaxInFlight, encode(s.Notice)},
		func(r *sql.Rows) error { return r.Scan(&revision, &consent) })
	return revision, consent, err
}

// Enable switches a subscription on or off.
func (o *Operator) Enable(ctx context.Context, a manage.Actor, id int64, enabled bool) (revision int64, err error) {
	err = o.query(ctx, "enable", "SELECT relay.operator_enable($1::text, $2::bigint, $3::boolean)", []any{a.Tenant, id, enabled},
		func(r *sql.Rows) error { return r.Scan(&revision) })
	return revision, err
}

// Remove deletes a subscription and its deliveries. Its history stays.
func (o *Operator) Remove(ctx context.Context, a manage.Actor, id int64) error {
	return o.query(ctx, "remove", "SELECT relay.operator_remove($1::text, $2::bigint)::text", []any{a.Tenant, id},
		func(*sql.Rows) error { return nil })
}

// History lists changes, newest first, before the given entry or from the newest.
func (o *Operator) History(ctx context.Context, a manage.Actor, before int64, limit int) (out []manage.Change, err error) {
	err = o.query(ctx, "history", `SELECT id, changed_at, subscription_id, action, source, subscriber, coalesce(subject, ''),
 to_json(event_types)::text, endpoint, enabled, consent, revision, changed_by, event, notice::text
 FROM relay.operator_history($1::text, nullif($2::bigint, 0), $3::integer)`, []any{a.Tenant, before, limit}, func(r *sql.Rows) error {
		var c manage.Change
		err := r.Scan(&c.ID, &c.At, &c.SubscriptionID, &c.Action, &c.Source, &c.Subscriber, &c.Subject, types{&c.EventTypes},
			&c.Endpoint, &c.Enabled, &c.Consent, &c.Revision, &c.By, &c.Event, notice{&c.Notice})
		out = append(out, c)
		return err
	})
	return out, err
}

// Connections lists what one person can decide about.
func (c *Consent) Connections(ctx context.Context, a manage.Actor, after int64, limit int) (out []manage.Connection, err error) {
	err = c.query(ctx, "connections", `SELECT id, source, subscriber, to_json(event_types)::text, destination, enabled, consent, revision,
 notice::text, kept_hours, coalesce(last_event, ''), coalesce(last_at, 'epoch')
 FROM relay.consent_list($1::text, $2::text, $3::bigint, $4::integer)`, []any{a.Tenant, a.Subject, after, limit}, func(r *sql.Rows) error {
		var v manage.Connection
		err := r.Scan(&v.ID, &v.Source, &v.Subscriber, types{&v.EventTypes}, &v.Destination, &v.Enabled, &v.Consent, &v.Revision,
			notice{&v.Notice}, &v.KeptHours, &v.LastEvent, &v.LastAt)
		out = append(out, v)
		return err
	})
	return out, err
}

// Decide records one person's choice. A grant needs the revision they saw.
func (c *Consent) Decide(ctx context.Context, a manage.Actor, id int64, consent bool, revision int64) (d manage.Decision, err error) {
	err = c.query(ctx, "decide", "SELECT consent, revision, changed FROM relay.consent_decide($1::text, $2::text, $3::bigint, $4::boolean, $5::bigint)",
		[]any{a.Tenant, a.Subject, id, consent, revision}, func(r *sql.Rows) error { return r.Scan(&d.Consent, &d.Revision, &d.Changed) })
	return d, err
}

// WithdrawAll ends every consent of one person and returns how many there were.
func (c *Consent) WithdrawAll(ctx context.Context, a manage.Actor) (n int, err error) {
	err = c.query(ctx, "withdraw", "SELECT relay.consent_withdraw_all($1::text, $2::text)", []any{a.Tenant, a.Subject},
		func(r *sql.Rows) error { return r.Scan(&n) })
	return n, err
}

// Decisions lists one person's own history, newest first.
func (c *Consent) Decisions(ctx context.Context, a manage.Actor, before int64, limit int) (out []manage.PersonalChange, err error) {
	err = c.query(ctx, "decisions", `SELECT id, changed_at, action, source, subscriber, to_json(event_types)::text, destination, enabled, consent,
 connection_id, event, notice::text
 FROM relay.consent_history($1::text, $2::text, nullif($3::bigint, 0), $4::integer)`, []any{a.Tenant, a.Subject, before, limit}, func(r *sql.Rows) error {
		var v manage.PersonalChange
		err := r.Scan(&v.ID, &v.At, &v.Action, &v.Source, &v.Subscriber, types{&v.EventTypes}, &v.Destination, &v.Enabled, &v.Consent,
			&v.Connection, &v.Event, notice{&v.Notice})
		out = append(out, v)
		return err
	})
	return out, err
}
