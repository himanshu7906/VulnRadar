// Command radar runs the whole VulnRadar service in one process:
// dashboard + setup wizard, GitHub polling (and optional webhooks),
// advisory sync loop and per-repo job workers.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"vulnradar/internal/app"
	"vulnradar/internal/config"
	"vulnradar/internal/engine"
	"vulnradar/internal/githubapp"
	"vulnradar/internal/lockfile"
	"vulnradar/internal/osv"
	"vulnradar/internal/poll"
	"vulnradar/internal/settings"
	"vulnradar/internal/store"
	"vulnradar/internal/web"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("VulnRadar stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	boot, err := config.LoadBootstrap(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := store.Open(boot.DBPath)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := db.Close(); cerr != nil {
			log.Error("close database", "err", cerr)
		}
	}()
	if err := db.ResetRunning(ctx); err != nil {
		return err
	}

	rt := &app.Runtime{
		Settings:  settings.New(db, os.Getenv),
		Cache:     db,
		Bootstrap: boot,
		HTTP:      &http.Client{Timeout: config.HTTPClientTimeout},
		Log:       log,
	}
	if err := rt.Reload(ctx); err != nil {
		return fmt.Errorf("settings: %w", err)
	}

	notFound := func(err error) bool { return errors.Is(err, githubapp.ErrNotFound) }
	registry := lockfile.DefaultRegistry()
	eng := &engine.Engine{
		Store: db, Repos: rt, NotFound: notFound, Lockfiles: registry,
		Judge: rt, Notifier: rt, Log: log,
	}
	poller := &poll.Poller{GitHub: rt.GitHub, Store: db, LockfilePaths: registry.Paths(), NotFound: notFound, Log: log}
	rt.Poller = poller
	syncer := &osv.Syncer{
		Store:      db,
		HTTP:       &http.Client{Timeout: config.LargeDownloadTimeout},
		BaseURL:    config.OSVBaseURL,
		Ecosystems: config.SyncEcosystems,
		Log:        log,
	}

	setupToken := ""
	if !rt.Live().PasswordSet() {
		setupToken = randomHex(16)
	}
	srv := &web.Server{
		Store: db, Backend: rt, IsLockfile: registry.IsLockfile, Log: log,
		SyncInterval: boot.SyncInterval, PollInterval: boot.PollInterval,
		PublicURL: boot.PublicURL, SetupToken: setupToken,
	}
	handler, err := srv.Handler()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", boot.Addr)
	if err != nil {
		return fmt.Errorf("cannot listen on %s (is VulnRadar already running?): %w", boot.Addr, err)
	}
	httpServer := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		engine.RunWorkers(ctx, db, eng.Handle, engine.PoolConfig{
			Workers:      boot.Workers,
			PollInterval: config.DefaultJobPollInterval,
			JobTimeout:   config.DefaultJobTimeout,
			RetryBackoff: config.JobRetryBaseDelay,
			MaxAttempts:  config.MaxJobAttempts,
		}, log)
	}()
	go func() {
		defer wg.Done()
		runSyncLoop(ctx, syncer, eng, db, boot.SyncInterval, log)
	}()
	go func() {
		defer wg.Done()
		every(ctx, boot.PollInterval, func() {
			res, err := poller.Poll(ctx)
			if err != nil && ctx.Err() == nil {
				log.Warn("check github repos", "err", err)
			}
			if res != (poll.Result{}) {
				log.Info("github repos checked", "added", res.Added, "removed", res.Removed, "lockfiles_changed", res.Changed)
			}
		})
	}()

	serveErr := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
		close(serveErr)
	}()
	announce(log, localURL(boot.Addr), setupToken)

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if err != nil {
			stop()
			wg.Wait()
			return err
		}
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), config.ShutdownTimeout)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Error("http shutdown", "err", err)
	}
	wg.Wait()
	return nil
}

// announce prints where to open VulnRadar and, on first start, opens the setup page.
func announce(log *slog.Logger, base, setupToken string) {
	if setupToken == "" {
		fmt.Printf("\n  VulnRadar is running: %s\n\n", base)
		return
	}
	setupURL := base + config.RouteSetup + "?token=" + setupToken
	fmt.Printf("\n  VulnRadar is running. Finish setup in your browser:\n\n      %s\n\n  (this link works once and only until you choose a password)\n\n", setupURL)
	if os.Getenv(config.EnvNoBrowser) == "" {
		if err := openBrowser(setupURL); err != nil {
			log.Debug("could not open a browser", "err", err)
		}
	}
}

// localURL turns ":8080" into "http://localhost:8080".
func localURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://localhost:8080"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}

// every runs fn now and then at each interval until ctx ends.
func every(ctx context.Context, interval time.Duration, fn func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		fn()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// runSyncLoop syncs OSV now and then every interval, queueing impact jobs for changed advisories.
func runSyncLoop(ctx context.Context, syncer *osv.Syncer, eng *engine.Engine, db *store.Store, interval time.Duration, log *slog.Logger) {
	every(ctx, interval, func() {
		res, err := syncer.Sync(ctx)
		if err != nil {
			if ctx.Err() == nil {
				log.Error("advisory sync", "err", err)
			}
			return
		}
		if kvErr := db.SetKV(ctx, config.KVKeyLastAdvisoryCheck, time.Now().UTC().Format(time.RFC3339)); kvErr != nil {
			log.Error("record advisory check time", "err", kvErr)
		}
		if res.FullImport {
			if err := eng.EnqueueRescanAll(ctx); err != nil {
				log.Error("queue rescans", "err", err)
			}
		}
		if len(res.Changed) > 0 {
			if err := eng.EnqueueImpact(ctx, res.Changed); err != nil {
				log.Error("queue impact jobs", "err", err)
			}
		}
	})
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand never fails on supported platforms
	return hex.EncodeToString(b)
}
