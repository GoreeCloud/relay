// Command probe sends and receives synthetic events for a staging trial. It is a
// test tool: it runs next to relayd in the same image and is never installed.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GoreeCloud/relay"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal("usage: probe init|receive|control|send")
	}
	f := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := f.String("dir", ".", "init: output directory")
	ip := f.String("ip", "", "init: receiver address")
	names := f.String("keys", "", "init: comma-separated key names")
	cert := f.String("cert", "", "receive: certificate")
	certKey := f.String("cert-key", "", "receive: certificate key")
	keyFile := f.String("key", "", "receive, send: whsec_ key file")
	query := f.String("q", "", "control: for example status=503 or reset=1")
	url := f.String("url", "", "send: relayd address")
	publisher := f.String("publisher", "", "send: publisher name")
	source := f.String("source", "", "send: event source")
	prefix := f.String("prefix", "", "send: event ID prefix")
	n := f.Int("n", 1, "send: number of events")
	parallel := f.Int("parallel", 1, "send: requests at once")
	every := f.Duration("every", 0, "send: pause between events of one sender")
	_ = f.Parse(os.Args[2:])
	var err error
	switch os.Args[1] {
	case "init":
		err = initialize(*dir, *ip, strings.Split(*names, ","))
	case "receive":
		err = receive(*cert, *certKey, *keyFile)
	case "control":
		var resp *http.Response
		if resp, err = http.Get("http://127.0.0.1:9000/?" + *query); err == nil {
			defer resp.Body.Close()
			_, err = io.Copy(os.Stdout, resp.Body)
		}
	case "send":
		err = send(*url, *publisher, *source, *prefix, *keyFile, *n, *parallel, *every)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

// initialize writes new signing keys and a certificate for the receiver.
func initialize(dir, ip string, names []string) error {
	address := net.ParseIP(ip)
	if address == nil {
		return fmt.Errorf("invalid address %q", ip)
	}
	for _, name := range names {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		if err := create(filepath.Join(dir, name+".key"), "whsec_"+base64.StdEncoding.EncodeToString(b)+"\n", 0o400); err != nil {
			return err
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "relay staging receiver"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour), IPAddresses: []net.IP{address}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err = create(filepath.Join(dir, "receiver.pem"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), 0o444); err != nil {
		return err
	}
	return create(filepath.Join(dir, "receiver-tls.key"), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})), 0o400)
}

func create(path, content string, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err = f.WriteString(content); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func readKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(string(b)), "whsec_"))
}

func percentiles(v []time.Duration) map[string]float64 {
	out := map[string]float64{}
	if len(v) == 0 {
		return out
	}
	slices.Sort(v)
	for name, p := range map[string]float64{"p50_ms": .5, "p95_ms": .95, "p99_ms": .99, "max_ms": 1} {
		out[name] = float64(v[int(p*float64(len(v)-1))].Microseconds()) / 1000
	}
	return out
}

func receive(cert, certKey, keyFile string) error {
	key, err := readKey(keyFile)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	status := http.StatusNoContent
	seen := map[string]int{}
	var latency []time.Duration
	refused, unverifiable := 0, 0
	hook := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		ts, _ := strconv.ParseInt(r.Header.Get("Webhook-Timestamp"), 10, 64)
		id := r.Header.Get("Webhook-Id")
		ok := relay.Verify([][]byte{key}, id, ts, body, r.Header.Get("Webhook-Signature"), time.Now(), time.Minute) == nil
		// Deduplicate as documented: by Webhook-Id alone.
		var event struct {
			Time time.Time `json:"time"`
		}
		_ = json.Unmarshal(body, &event)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case !ok:
			unverifiable++
			w.WriteHeader(http.StatusUnauthorized)
			return
		case status >= 300:
			refused++
		default:
			if seen[id]++; seen[id] == 1 {
				latency = append(latency, time.Since(event.Time))
			}
		}
		w.WriteHeader(status)
	})
	control := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if s, err := strconv.Atoi(r.URL.Query().Get("status")); err == nil && s >= 200 && s < 600 {
			status = s
		}
		repeated := 0
		for _, n := range seen {
			repeated += n - 1
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "events": len(seen), "repeated": repeated,
			"refused": refused, "unverifiable": unverifiable, "latency": percentiles(latency)})
		if r.URL.Query().Get("reset") != "" {
			clear(seen)
			latency, refused, unverifiable = nil, 0, 0
		}
	})
	failed := make(chan error, 2)
	go func() {
		s := &http.Server{Addr: "127.0.0.1:9000", Handler: control, ReadTimeout: 5 * time.Second}
		failed <- s.ListenAndServe()
	}()
	go func() {
		s := &http.Server{Addr: ":8443", Handler: hook, ReadTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
		failed <- s.ListenAndServeTLS(cert, certKey)
	}()
	return <-failed
}

func send(url, publisher, source, prefix, keyFile string, n, parallel int, every time.Duration) error {
	key, err := readKey(keyFile)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: parallel}}
	var mu sync.Mutex
	var latency []time.Duration
	results := map[string]int{}
	next := make(chan int)
	var wg sync.WaitGroup
	start := time.Now()
	for range parallel {
		wg.Go(func() {
			for i := range next {
				id := prefix + "-" + strconv.Itoa(i)
				body, _ := json.Marshal(map[string]any{"specversion": "1.0", "source": source, "id": id, "type": "staging.synthetic",
					"time": time.Now().UTC().Format(time.RFC3339Nano), "data": map[string]any{"n": i, "filler": strings.Repeat("x", 512)}})
				ts := time.Now().Unix()
				signature, err := relay.Sign(key, id, ts, body)
				if err != nil {
					log.Fatal(err)
				}
				r, err := http.NewRequest("POST", url+"/v1/publishers/"+publisher+"/events", bytes.NewReader(body))
				if err != nil {
					log.Fatal(err)
				}
				r.Header = http.Header{"Content-Type": {"application/cloudevents+json"}, "Webhook-Id": {id},
					"Webhook-Timestamp": {strconv.FormatInt(ts, 10)}, "Webhook-Signature": {signature}}
				began, outcome := time.Now(), "unreachable"
				if resp, err := client.Do(r); err == nil {
					var reply struct{ Status string }
					_ = json.NewDecoder(resp.Body).Decode(&reply)
					resp.Body.Close()
					outcome = strconv.Itoa(resp.StatusCode) + " " + reply.Status
				}
				took := time.Since(began)
				mu.Lock()
				results[outcome]++
				latency = append(latency, took)
				mu.Unlock()
				time.Sleep(every)
			}
		})
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
	took := time.Since(start)
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"results": results, "seconds": took.Seconds(),
		"per_second": float64(n) / took.Seconds(), "latency": percentiles(latency)})
}
