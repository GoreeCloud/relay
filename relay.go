// Package relay implements bounded, offline event delivery primitives.
// It does not authenticate callers, persist events, or perform network requests.
package relay

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxBody = 1 << 20

var ErrInvalid = errors.New("invalid relay input")
var ErrSignature = errors.New("signature verification failed")

// EventKey is the source-scoped CloudEvents identifier, not an authorization token.
type EventKey struct {
	Source string
	ID     string
}

// ValidateEvent checks the supported structured JSON envelope subset. Unknown
// extensions are retained by callers using the original body. It does not
// authorize the source or claim full CloudEvents conformance.
func ValidateEvent(body []byte) (EventKey, error) {
	if len(body) == 0 || len(body) > MaxBody || !utf8.Valid(body) {
		return EventKey{}, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(body))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return EventKey{}, ErrInvalid
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return EventKey{}, ErrInvalid
		}
		name, ok := k.(string)
		if !ok || len(name) > 128 {
			return EventKey{}, ErrInvalid
		}
		if _, exists := fields[name]; exists || len(fields) >= 64 {
			return EventKey{}, ErrInvalid
		}
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return EventKey{}, ErrInvalid
		}
		fields[name] = v
	}
	if t, err = d.Token(); err != nil || t != json.Delim('}') {
		return EventKey{}, ErrInvalid
	}
	if _, err = d.Token(); err != io.EOF {
		return EventKey{}, ErrInvalid
	}
	get := func(k string) string {
		var v string
		if json.Unmarshal(fields[k], &v) != nil {
			return ""
		}
		return v
	}
	source, id, kind := get("source"), get("id"), get("type")
	if get("specversion") != "1.0" || !validText(source, 512) || !validText(id, 256) || !validText(kind, 256) {
		return EventKey{}, ErrInvalid
	}
	if _, err = url.Parse(source); err != nil {
		return EventKey{}, ErrInvalid
	}
	if _, ok := fields["time"]; ok {
		if _, err = time.Parse(time.RFC3339Nano, get("time")); err != nil {
			return EventKey{}, ErrInvalid
		}
	}
	if _, a := fields["data"]; a {
		if _, b := fields["data_base64"]; b {
			return EventKey{}, ErrInvalid
		}
	}
	return EventKey{source, id}, nil
}
func validText(s string, max int) bool {
	if s == "" || len(s) > max || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
func validID(id string) bool {
	return validText(id, 256) && !strings.ContainsAny(id, ". \t\r\n")
}

// Sign signs exact raw payload bytes using the Standard Webhooks HMAC v1
// construction. key is decoded raw secret bytes, never the whsec_ text.
func Sign(key []byte, id string, ts int64, body []byte) (string, error) {
	if len(key) < 24 || len(key) > 64 || !validID(id) || ts <= 0 || len(body) > MaxBody {
		return "", ErrInvalid
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + strconv.FormatInt(ts, 10) + "."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

// Verify verifies bounded symmetric v1 signatures and rotating keys. The
// caller must atomically deduplicate event IDs after verification; timestamp
// tolerance alone does not prevent replay. No secrets are logged.
func Verify(keys [][]byte, id string, ts int64, body []byte, header string, now time.Time, tolerance time.Duration) error {
	if len(keys) == 0 || len(keys) > 4 || len(header) > 2048 || tolerance < time.Second || tolerance > 5*time.Minute || ts <= 0 || !validID(id) || len(body) > MaxBody {
		return ErrSignature
	}
	n := now.Unix()
	delta := int64(tolerance / time.Second)
	if ts < n-delta || ts > n+delta {
		return ErrSignature
	}
	sigs := strings.Fields(header)
	if len(sigs) == 0 || len(sigs) > 8 {
		return ErrSignature
	}
	matched := false
	for _, key := range keys {
		expected, err := Sign(key, id, ts, body)
		if err != nil {
			return ErrSignature
		}
		for _, sig := range sigs {
			if hmac.Equal([]byte(expected), []byte(sig)) {
				matched = true
			}
		}
	}
	if !matched {
		return ErrSignature
	}
	return nil
}

// RetryDelay returns a deterministic bounded exponential delay for a failed
// attempt. The caller owns persistence, jitter, Retry-After, and lease fencing.
func RetryDelay(attempt, maxAttempts int, base, cap time.Duration) (time.Duration, bool) {
	if attempt < 1 || maxAttempts < 2 || maxAttempts > 64 || attempt >= maxAttempts || base <= 0 || cap < base {
		return 0, false
	}
	delay := base
	for i := 1; i < attempt; i++ {
		if delay > cap/2 {
			return cap, true
		}
		delay *= 2
	}
	return delay, true
}
