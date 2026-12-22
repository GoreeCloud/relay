package pgstore

import (
	"errors"
	"fmt"
	"testing"

	"github.com/GoreeCloud/relay/ingress"
)

type stateError string

func (e stateError) Error() string    { return "state " + string(e) }
func (e stateError) SQLState() string { return string(e) }

// Behavior against a real database is covered by tests/e2e.
func TestClassify(t *testing.T) {
	for state, want := range map[string]error{
		"42501": ingress.ErrDenied, "22023": ingress.ErrInvalid,
		"23505": ingress.ErrConflict, "54000": ingress.ErrQuota,
	} {
		if err := classify(fmt.Errorf("wrapped: %w", stateError(state))); err != want {
			t.Error(state, err)
		}
	}
	// Anything else must stay retryable rather than look like a decision.
	for _, cause := range []error{stateError("25001"), stateError("57014"), errors.New("reset")} {
		err := classify(cause)
		if !errors.Is(err, cause) || errors.Is(err, ingress.ErrDenied) || errors.Is(err, ingress.ErrInvalid) ||
			errors.Is(err, ingress.ErrConflict) || errors.Is(err, ingress.ErrQuota) {
			t.Error(cause, err)
		}
	}
	if _, err := New(nil); err == nil {
		t.Error("accepted nil database")
	}
}
