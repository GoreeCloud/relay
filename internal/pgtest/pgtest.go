// Package pgtest runs one disposable PostgreSQL container for a test. The
// container has no network; only its socket directory is shared with the host.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// DB is a running database with no roles or schema of its own yet.
type DB struct {
	t       testing.TB
	Dir, ID string
}

// Docker runs one docker command and returns its trimmed output.
func Docker(t testing.TB, stdin string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v: %s", args[0], err, out)
	}
	return strings.TrimSpace(string(out))
}

// Random returns 32 random bytes.
func Random(t testing.TB) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// Image returns the pinned image selected by RELAY_E2E_IMAGE, or skips the test.
func Image(t testing.TB) string {
	t.Helper()
	image := os.Getenv("RELAY_E2E_IMAGE")
	if !strings.HasPrefix(image, "postgres@sha256:") {
		t.Skip("set RELAY_E2E_IMAGE to a pinned postgres@sha256 image")
	}
	return image
}

// Empty starts a database without the relay roles or schema.
func Empty(t testing.TB) *DB {
	t.Helper()
	image := Image(t)
	dir, err := os.MkdirTemp("", "relay-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error("socket directory not removed:", err)
		}
	})
	if err = os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	id := Docker(t, "", "run", "-d", "--pull=never", "--name", "relay-e2e-"+hex.EncodeToString(Random(t)[:6]),
		"--label", "org.goreecloud.fixture=relay", "--network", "none", "--memory", "256m", "--cpus", "1",
		"--pids-limit", "128", "-v", dir+":/var/run/postgresql", "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
		image, "-c", "listen_addresses=", "-c", "max_connections=60")
	t.Cleanup(func() {
		// The image takes ownership of the socket directory; hand it back first.
		owner := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
		_ = exec.Command("docker", "exec", "-u", "0", id, "chown", owner, "/var/run/postgresql").Run()
		Docker(t, "", "rm", "-f", "-v", id)
	})
	d := &DB{t, dir, id}
	d.Ready()
	d.Admin(`CREATE ROLE relay_owner NOLOGIN; CREATE ROLE relay_publisher NOLOGIN; CREATE ROLE relay_worker NOLOGIN;
CREATE ROLE relay_maintenance NOLOGIN; CREATE ROLE relay_operator NOLOGIN; CREATE ROLE relay_consent NOLOGIN; GRANT CREATE ON DATABASE postgres TO relay_owner;`)
	return d
}

// Start returns a database with the relay schema installed.
func Start(t testing.TB) *DB {
	t.Helper()
	d := Empty(t)
	d.Install()
	return d
}

// Install loads the relay schema.
func (d *DB) Install() {
	d.t.Helper()
	for _, step := range []string{"001-foundation.sql", "002-consent-management.sql", "003-connection-notices.sql"} {
		schema, err := os.ReadFile(filepath.Join(Root(), "storage", "postgres", step))
		if err != nil {
			d.t.Fatal(err)
		}
		d.Admin("SET ROLE relay_owner;\n" + string(schema))
	}
}

// Root is the repository directory.
func Root() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// Ready waits for the final server; the image runs a temporary one first.
func (d *DB) Ready() {
	d.t.Helper()
	for range 150 {
		if exec.Command("docker", "exec", d.ID, "sh", "-c",
			`test "$(cat /proc/1/comm)" = postgres && psql -XqAt -U postgres -c 'SELECT 1'`).Run() == nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	d.t.Fatal("PostgreSQL did not become ready")
}

// Admin runs SQL as the superuser and returns unaligned output.
func (d *DB) Admin(q string) string {
	d.t.Helper()
	return Docker(d.t, q, "exec", "-i", d.ID, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres")
}

// URL addresses the database through its socket as the given login.
func (d *DB) URL(login string) string {
	return "host=" + d.Dir + " user=" + login + " dbname=postgres sslmode=disable"
}
