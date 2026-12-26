package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5"
)

// config holds no secrets: every key and database address is a file path,
// relative to the configuration file unless absolute.
type config struct {
	Listen       string `json:"listen"`
	HealthListen string `json:"health_listen"`
	TLS          *struct {
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
	} `json:"tls"`
	// BehindTLSProxy acknowledges that a proxy on a private network terminates TLS.
	BehindTLSProxy bool `json:"behind_tls_proxy"`
	// AllowPlaintextDatabase permits an unencrypted connection to a database that
	// is not on this host, for example on a private container network.
	AllowPlaintextDatabase bool `json:"allow_plaintext_database"`
	MaxRequests            int  `json:"max_requests"` // in progress at once; default 64

	Publishers []struct {
		Name            string   `json:"name"`
		Source          string   `json:"source"`
		KeyFiles        []string `json:"key_files"`
		DatabaseURLFile string   `json:"database_url_file"`
		RatePerMinute   int      `json:"rate_per_minute"` // default 600
	} `json:"publishers"`
	Tenants []struct {
		Name            string                      `json:"name"`
		DatabaseURLFile string                      `json:"database_url_file"`
		Workers         int                         `json:"workers"` // default 2
		Subscribers     map[string]subscriberConfig `json:"subscribers"`
	} `json:"tenants"`
	Maintenance *struct {
		DatabaseURLFile string `json:"database_url_file"`
	} `json:"maintenance"`
	// The management APIs are off unless configured. Each has its own listener.
	OperatorAPI *struct {
		Listen    string           `json:"listen"`
		Identity  identityConfig   `json:"identity"`
		Operators []operatorConfig `json:"operators"`
	} `json:"operator_api"`
	ConsentAPI *struct {
		Listen          string         `json:"listen"`
		Identity        identityConfig `json:"identity"`
		Tenant          string         `json:"tenant"`
		DatabaseURLFile string         `json:"database_url_file"`
	} `json:"consent_api"`

	dir string
}

// operatorConfig names one person who may manage one tenant's connections.
type operatorConfig struct {
	Name            string `json:"name"`    // for the log
	Subject         string `json:"subject"` // their identifier (sub) at the issuer
	Tenant          string `json:"tenant"`
	DatabaseURLFile string `json:"database_url_file"`
}

type subscriberConfig struct {
	KeyFiles []string       `json:"key_files"`
	Private  []netip.Prefix `json:"private_networks"`
	Ports    []uint16       `json:"ports"`
	CAFile   string         `json:"ca_file"`
}

func loadConfig(path string) (*config, error) {
	b, err := readBounded(path, 1<<20)
	if err != nil {
		return nil, err
	}
	c := &config{dir: filepath.Dir(path)}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(c); err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("configuration: unexpected data after the object")
	}
	if c.MaxRequests == 0 {
		c.MaxRequests = 64
	}
	switch {
	case c.Listen == "" || c.HealthListen == "":
		return nil, errors.New("configuration: listen and health_listen are required")
	case c.MaxRequests < 1 || c.MaxRequests > 4096:
		return nil, errors.New("configuration: max_requests must be 1 to 4096")
	case c.TLS != nil && c.BehindTLSProxy:
		return nil, errors.New("configuration: choose tls or behind_tls_proxy, not both")
	case c.TLS == nil && !c.BehindTLSProxy && !loopback(c.Listen):
		return nil, errors.New("configuration: a non-loopback listener needs tls or behind_tls_proxy")
	case len(c.Publishers) == 0:
		return nil, errors.New("configuration: at least one publisher is required")
	}
	for i := range c.Publishers {
		p := &c.Publishers[i]
		if p.RatePerMinute == 0 {
			p.RatePerMinute = 600
		}
		if p.RatePerMinute < 1 || p.RatePerMinute > 60000 {
			return nil, fmt.Errorf("configuration: publisher %q rate_per_minute must be 1 to 60000", p.Name)
		}
	}
	seen := map[string]bool{}
	for i := range c.Tenants {
		t := &c.Tenants[i]
		if t.Workers == 0 {
			t.Workers = 2
		}
		if t.Name == "" || seen[t.Name] || t.Workers < 1 || t.Workers > 64 {
			return nil, fmt.Errorf("configuration: tenant %d needs a unique name and 1 to 64 workers", i)
		}
		seen[t.Name] = true
	}
	management := c.listeners()
	for _, address := range management[1:] {
		if address != "" && c.TLS == nil && !c.BehindTLSProxy && !loopback(address) {
			return nil, errors.New("configuration: a non-loopback management listener needs tls or behind_tls_proxy")
		}
	}
	if a := c.OperatorAPI; a != nil {
		names := map[string]bool{}
		for _, o := range a.Operators {
			if o.Name == "" || !person(o.Subject) || !seen[o.Tenant] || names["n"+o.Name] || names["s"+o.Subject] {
				return nil, errors.New("configuration: each operator needs a unique name, a unique subject and a configured tenant")
			}
			names["n"+o.Name], names["s"+o.Subject] = true, true
		}
		if a.Listen == "" || len(a.Operators) == 0 {
			return nil, errors.New("configuration: operator_api needs listen and at least one operator")
		}
	}
	if a := c.ConsentAPI; a != nil && (a.Listen == "" || !seen[a.Tenant]) {
		return nil, errors.New("configuration: consent_api needs listen and a configured tenant")
	}
	return c, nil
}

// listeners returns the event, operator and consent addresses; empty means off.
func (c *config) listeners() [3]string {
	out := [3]string{c.Listen}
	if c.OperatorAPI != nil {
		out[1] = c.OperatorAPI.Listen
	}
	if c.ConsentAPI != nil {
		out[2] = c.ConsentAPI.Listen
	}
	return out
}

// person refuses values that the schema gives a special meaning.
func person(subject string) bool {
	return subject != "" && subject != "*" && subject != "unassigned" && len(subject) <= 256
}

// identities prepares the sign-in of each configured management API. The two
// must not share a key, or one could act as the other at Identity.
func (c *config) identities(log *slog.Logger) (operator, consent *identity, err error) {
	if a := c.OperatorAPI; a != nil {
		if operator, err = c.identity("operator_api", operatorService, operatorScope, a.Identity, log); err != nil {
			return nil, nil, err
		}
	}
	if a := c.ConsentAPI; a != nil {
		if consent, err = c.identity("consent_api", consentService, consentScope, a.Identity, log); err != nil {
			return nil, nil, err
		}
	}
	if operator != nil && consent != nil && operator.config.Key.String() == consent.config.Key.String() {
		return nil, nil, errors.New("configuration: operator_api and consent_api need different identity keys")
	}
	return operator, consent, nil
}

func loopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || (err == nil && ip.IsLoopback())
}

func (c *config) path(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.dir, p)
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return b, err
}

// secretBytes reads a file that other users cannot read and only its owner can
// change. Errors name the file, never its content.
func (c *config) secretBytes(p string, limit int64) ([]byte, error) {
	if p == "" {
		return nil, errors.New("a secret file path is missing")
	}
	p = c.path(p)
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o027 != 0 {
		return nil, fmt.Errorf("%s: must not be readable by others or writable by its group (use 0400 or 0440)", p)
	}
	return readBounded(p, limit)
}

func (c *config) secret(p string) (string, error) {
	b, err := c.secretBytes(p, 4<<10)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("%s: empty", c.path(p))
	}
	return s, nil
}

// keys reads Standard Webhooks secrets: whsec_ followed by base64.
func (c *config) keys(files []string) ([][]byte, error) {
	out := make([][]byte, len(files))
	for i, f := range files {
		s, err := c.secret(f)
		if err != nil {
			return nil, err
		}
		text, ok := strings.CutPrefix(s, "whsec_")
		if out[i], err = base64.StdEncoding.DecodeString(text); err != nil || !ok {
			return nil, fmt.Errorf("%s: not a whsec_ key", c.path(f))
		}
	}
	return out, nil
}

func (c *config) database(file string) (*pgx.ConnConfig, error) {
	url, err := c.secret(file)
	if err != nil {
		return nil, err
	}
	d, err := pgx.ParseConfig(url)
	if err != nil {
		// The parser's message can repeat parts of the address.
		return nil, fmt.Errorf("%s: not a valid database address", c.path(file))
	}
	plain := d.TLSConfig == nil
	for _, f := range d.Fallbacks {
		plain = plain || f.TLSConfig == nil
	}
	local := strings.HasPrefix(d.Host, "/") || loopback(net.JoinHostPort(d.Host, "0"))
	if plain && !local && !c.AllowPlaintextDatabase {
		return nil, fmt.Errorf("%s: use sslmode=verify-full, or set allow_plaintext_database for a private network", c.path(file))
	}
	// Bound how long a stuck statement or an abandoned transaction can hold locks.
	d.RuntimeParams["application_name"] = "relayd"
	d.RuntimeParams["statement_timeout"] = "5000"
	d.RuntimeParams["lock_timeout"] = "3000"
	d.RuntimeParams["idle_in_transaction_session_timeout"] = "10000"
	return d, nil
}

func (c *config) certificate() (*tls.Certificate, error) {
	if c.TLS == nil {
		return nil, nil
	}
	key, err := c.secretBytes(c.TLS.KeyFile, 64<<10)
	if err != nil {
		return nil, err
	}
	chain, err := readBounded(c.path(c.TLS.CertFile), 256<<10)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, errors.New("tls: certificate and key do not form a valid pair")
	}
	return &pair, nil
}

func (c *config) roots(p string) (*x509.CertPool, error) {
	if p == "" {
		return nil, nil // system roots
	}
	b, err := readBounded(c.path(p), 1<<20)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s: no certificates found", c.path(p))
	}
	return pool, nil
}
