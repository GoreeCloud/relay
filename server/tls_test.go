package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/relay/internal/pgtest"
)

func certificate(t *testing.T, dir string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "relay test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, "tls.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), 0o644)
	put(t, dir, "tls.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})), 0o400)
}

func publisherOnly(t *testing.T, db *pgtest.DB, dir string) object {
	t.Helper()
	db.Admin(`CREATE ROLE pub LOGIN; GRANT relay_publisher TO pub;
INSERT INTO relay.source_policy VALUES ('a','` + source + `',300,100);
INSERT INTO relay.publisher_grant VALUES ('pub','` + source + `','a',true);`)
	put(t, dir, "a.key", secretKey(pgtest.Random(t)), 0o400)
	return object{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0",
		"publishers": []object{{"name": "alpha", "source": source, "key_files": []string{"a.key"}, "database_url_file": "pub.db"}}}
}

func TestTLSAndCertificateRenewal(t *testing.T) {
	db, dir := pgtest.Start(t), t.TempDir()
	c := publisherOnly(t, db, dir)
	put(t, dir, "pub.db", db.URL("pub"), 0o400)
	certificate(t, dir, 1)
	c["tls"] = object{"cert_file": "tls.pem", "key_file": "tls.key"}
	path := putJSON(t, dir, c)
	var out buffer
	ctx, stop := context.WithCancel(t.Context())
	reload, address, ended := make(chan os.Signal), make(chan string, 1), make(chan error, 1)
	go func() {
		ended <- run(ctx, path, reload, slog.New(slog.NewJSONHandler(&out, nil)), func(a ...string) { address <- a[0] })
	}()
	var at string
	select {
	case at = <-address:
	case err := <-ended:
		t.Fatal(err)
	}
	served := func(limit uint16) (int64, error) {
		conn, err := tls.Dial("tcp", at, &tls.Config{InsecureSkipVerify: true, MaxVersion: limit}) // test inspects the certificate itself
		if err != nil {
			return 0, err
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64(), nil
	}
	if n, err := served(0); n != 1 || err != nil {
		t.Error(n, err)
	}
	if _, err := served(tls.VersionTLS11); err == nil {
		t.Error("accepted TLS 1.1")
	}
	if resp, err := http.Get("http://" + at + "/"); err == nil {
		if resp.Body.Close(); resp.StatusCode != 400 {
			t.Error("plaintext request was served", resp.StatusCode)
		}
	}
	certificate(t, dir, 2)
	reload <- os.Interrupt
	until(t, "reload", func() bool { return strings.Contains(out.String(), `"msg":"reloaded"`) })
	if n, err := served(0); n != 2 || err != nil {
		t.Error("renewed certificate not served", n, err)
	}
	stop()
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

// Runs the real image the way docs/SERVER.md describes: no capabilities, no
// writable files, an ordinary user and, here, no network.
func TestContainerImage(t *testing.T) {
	image := os.Getenv("RELAY_E2E_SERVER_IMAGE")
	if image == "" {
		t.Skip("set RELAY_E2E_SERVER_IMAGE to a locally built image")
	}
	db, dir := pgtest.Start(t), t.TempDir()
	c := publisherOnly(t, db, dir)
	c["health_listen"] = "127.0.0.1:8081"
	put(t, dir, "pub.db", strings.Replace(db.URL("pub"), db.Dir, "/run/postgresql", 1), 0o400)
	putJSON(t, dir, c)
	user := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	name := filepath.Base(db.Dir) + "-server"
	pgtest.Docker(t, "", "run", "-d", "--pull=never", "--name", name, "--label", "org.goreecloud.fixture=relay",
		"--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", user,
		"--memory", "128m", "--pids-limit", "64", "-v", dir+":/etc/relay:ro", "-v", db.Dir+":/run/postgresql", image)
	t.Cleanup(func() { pgtest.Docker(t, "", "rm", "-f", "-v", name) })
	until(t, "container ready", func() bool { return exec.Command("docker", "exec", name, "/relayd", "-health").Run() == nil })
	pgtest.Docker(t, "", "kill", "--signal", "HUP", name)
	until(t, "container reload", func() bool { return strings.Contains(pgtest.Docker(t, "", "logs", name), `"msg":"reloaded"`) })
	if s := pgtest.Docker(t, "", "image", "inspect", "-f", "{{.Config.User}}", image); s != "65532:65532" {
		t.Error("image default user", s)
	}
	pgtest.Docker(t, "", "stop", "--time", "30", name)
	if s := pgtest.Docker(t, "", "inspect", "-f", "{{.State.ExitCode}} {{.State.OOMKilled}}", name); s != "0 false" {
		t.Error("exit", s)
	}
}
