// Command relayd runs GoreeCloud Relay: signed event ingress, outbound delivery
// and retention cleanup. SIGHUP reloads the configuration, keys and certificate.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"sync"
	"syscall"
	"time"
)

func main() {
	path := flag.String("config", "/etc/relay/relay.json", "configuration file")
	check := flag.Bool("check", false, "validate the configuration, keys and certificate, then exit; does not contact the database")
	health := flag.Bool("health", false, "ask a running server whether it is ready, then exit")
	version := flag.Bool("version", false, "print build information, then exit")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	var err error
	switch {
	case flag.NArg() > 0:
		err = errors.New("unexpected argument")
	case *version:
		info, _ := debug.ReadBuildInfo()
		fmt.Println(info)
	case *check:
		err = checkConfig(*path)
	case *health:
		err = askHealth(*path)
	default:
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		reload := make(chan os.Signal, 1)
		signal.Notify(reload, syscall.SIGHUP)
		err = run(ctx, *path, reload, log, func(string, string) {})
	}
	if err != nil {
		log.Error("stopped", "error", err.Error())
		os.Exit(1)
	}
}

// checkConfig reads everything build would, except the databases.
func checkConfig(path string) error {
	c, err := loadConfig(path)
	if err != nil {
		return err
	}
	if _, err = c.certificate(); err != nil {
		return err
	}
	files := []string{}
	for _, p := range c.Publishers {
		if _, err = c.keys(p.KeyFiles); err != nil {
			return err
		}
		files = append(files, p.DatabaseURLFile)
	}
	for _, t := range c.Tenants {
		for _, s := range t.Subscribers {
			if _, err = c.keys(s.KeyFiles); err != nil {
				return err
			}
			if _, err = c.roots(s.CAFile); err != nil {
				return err
			}
		}
		files = append(files, t.DatabaseURLFile)
	}
	if c.Maintenance != nil {
		files = append(files, c.Maintenance.DatabaseURLFile)
	}
	for _, f := range files {
		if _, err = c.database(f); err != nil {
			return err
		}
	}
	return nil
}

func askHealth(path string) error {
	c, err := loadConfig(path)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(c.HealthListen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/readyz")
	if err != nil {
		return errors.New("health listener is not reachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("not ready")
	}
	return nil
}

// current is the runtime in use. Requests hold a reference so that a reload
// never closes a database pool underneath them.
type current struct {
	mu sync.RWMutex
	rt *runtime
}

func (c *current) acquire() (*runtime, func()) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	rt := c.rt
	rt.requests.Add(1)
	return rt, rt.requests.Done
}

func (c *current) swap(next *runtime) *runtime {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.rt
	c.rt = next
	return old
}

func run(ctx context.Context, path string, reload <-chan os.Signal, log *slog.Logger, listening func(service, health string)) error {
	c, err := loadConfig(path)
	if err != nil {
		return err
	}
	load := func(c *config) (*runtime, error) {
		limit, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return build(limit, c, log)
	}
	first, err := load(c)
	if err != nil {
		return err
	}
	state := &current{rt: first}
	service, err := net.Listen("tcp", c.Listen)
	if err != nil {
		first.closePools()
		return err
	}
	defer service.Close()
	health, err := net.Listen("tcp", c.HealthListen)
	if err != nil {
		first.closePools()
		return err
	}
	defer health.Close()

	slots := make(chan struct{}, c.MaxRequests)
	quiet := stdlog.New(io.Discard, "", 0) // connection errors carry client addresses
	main := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				w.Header().Set("Retry-After", "5")
				http.Error(w, `{"status":"busy"}`, http.StatusServiceUnavailable)
				return
			}
			rt, done := state.acquire()
			defer done()
			rt.handler.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: quiet,
	}
	if c.TLS != nil {
		main.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			state.mu.RLock()
			defer state.mu.RUnlock()
			return state.rt.cert, nil
		}}
	}
	probes := &http.Server{Handler: probeHandler(state), ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second,
		MaxHeaderBytes: 4 << 10, ErrorLog: quiet}
	failed := make(chan error, 2)
	go func() {
		if c.TLS != nil {
			failed <- main.ServeTLS(service, "", "")
		} else {
			failed <- main.Serve(service)
		}
	}()
	go func() { failed <- probes.Serve(health) }()
	first.start()
	log.Info("started", "publishers", len(c.Publishers), "tenants", len(c.Tenants))
	listening(service.Addr().String(), health.Addr().String())

	var retiring sync.WaitGroup
	for done := false; !done; {
		select {
		case <-ctx.Done():
			done = true
		case err = <-failed:
			done = true
		case <-reload:
			next, err := loadConfig(path)
			if err == nil && (next.Listen != c.Listen || next.HealthListen != c.HealthListen || (next.TLS == nil) != (c.TLS == nil) || next.MaxRequests != c.MaxRequests) {
				err = errors.New("listen, health_listen, max_requests and the use of tls need a restart")
			}
			var rt *runtime
			if err == nil {
				rt, err = load(next)
			}
			if err != nil {
				log.Error("reload failed; previous configuration still in use", "error", err.Error())
				continue
			}
			rt.start()
			old := state.swap(rt)
			retiring.Go(old.retire)
			log.Info("reloaded", "publishers", len(next.Publishers), "tenants", len(next.Tenants))
		}
	}
	log.Info("stopping")
	limit, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stopErr := main.Shutdown(limit)
	state.swap(nil).retire()
	retiring.Wait()
	_ = probes.Close()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return stopErr
}

// probeHandler reports status codes only. Readiness is checked at most once a
// second however often it is asked.
func probeHandler(state *current) http.Handler {
	var mu sync.Mutex
	var checked time.Time
	var ok bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(checked) > time.Second {
			state.mu.RLock()
			rt := state.rt
			if rt != nil {
				rt.requests.Add(1)
			}
			state.mu.RUnlock()
			if ok = rt != nil; ok {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				ok = rt.ready(ctx) == nil
				cancel()
				rt.requests.Done()
			}
			checked = time.Now()
		}
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	return mux
}
