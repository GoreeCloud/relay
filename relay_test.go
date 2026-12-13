package relay

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestEvent(t *testing.T) {
	good := []byte(`{"specversion":"1.0","source":"urn:example:publisher","id":"one","type":"example.created","data":{"n":1}}`)
	k, e := ValidateEvent(good)
	if e != nil || k != (EventKey{"urn:example:publisher", "one"}) {
		t.Fatal(k, e)
	}
	for _, s := range []string{
		`{"specversion":"1.0","source":"urn:x","id":"a","id":"b","type":"x"}`,
		`{"specversion":"1.0","source":"urn:x","id":"a","type":"x","time":"yesterday"}`,
		`{"specversion":"1.0","source":"urn:x","id":"a","type":"x","data":1,"data_base64":"MQ=="}`,
		`{"specversion":"1.0","source":"%xx","id":"a","type":"x"}`,
		`{"specversion":"1.0","source":"urn:x","id":"a","type":"x"} {}`,
		`[]`, `{}`, `{"specversion":"1.0","source":"urn:x","id":null,"type":"x"}`,
	} {
		if _, err := ValidateEvent([]byte(s)); err == nil {
			t.Fatal("accepted invalid event", s)
		}
	}
	if _, err := ValidateEvent(bytes.Repeat([]byte("x"), MaxBody+1)); err == nil {
		t.Fatal("oversize")
	}
}
func TestSignature(t *testing.T) {
	key := bytes.Repeat([]byte{0x41}, 32)
	other := bytes.Repeat([]byte{0x42}, 32)
	ts := int64(1700000000)
	body := []byte("{\"test\":true}")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("message-1.1700000000.{\"test\":true}"))
	want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	sig, err := Sign(key, "message-1", ts, body)
	if err != nil || sig != want {
		t.Fatal("wire mismatch", err)
	}
	now := time.Unix(ts, 0)
	if err = Verify([][]byte{other, key}, "message-1", ts, body, "v2,ignored "+sig, now, time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id   string
		ts   int64
		body []byte
		h    string
		now  time.Time
	}{
		{"message-2", ts, body, sig, now}, {"message-1", ts, []byte("{}"), sig, now}, {"message-1", ts + 1, body, sig, now},
		{"message-1", ts, body, sig, now.Add(61 * time.Second)}, {"message-1", ts, body, sig, now.Add(-61 * time.Second)},
		{"message-1", ts, body, strings.Repeat("x", 2049), now}, {"message-1", ts, body, "v1,bad", now},
	} {
		if !errors.Is(Verify([][]byte{key}, c.id, c.ts, c.body, c.h, c.now, time.Minute), ErrSignature) {
			t.Fatal("invalid signature accepted")
		}
	}
	if _, err := Sign([]byte("short"), "message-1", ts, body); err == nil {
		t.Fatal("weak key")
	}
	if _, err := Sign(key, "bad.id", ts, body); err == nil {
		t.Fatal("ambiguous ID")
	}
}
func TestRetry(t *testing.T) {
	for i, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second} {
		got, ok := RetryDelay(i+1, 5, time.Second, 5*time.Second)
		if !ok || got != want {
			t.Fatal(i, got, ok)
		}
	}
	if _, ok := RetryDelay(5, 5, time.Second, 5*time.Second); ok {
		t.Fatal("exhausted")
	}
	if _, ok := RetryDelay(0, 5, time.Second, 5*time.Second); ok {
		t.Fatal("invalid attempt")
	}
	if got, ok := RetryDelay(63, 64, time.Duration(1<<62), time.Duration(1<<63-1)); !ok || got != time.Duration(1<<63-1) {
		t.Fatal("overflow", got)
	}
}
