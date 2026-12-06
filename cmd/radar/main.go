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
	"vulnradar/internal/fix"
	"vulnradar/internal/githubapp"
	"vulnradar/internal/httpx"
	"vulnradar/internal/lockfile"
	"vulnradar/internal/osv"
	"vulnradar/internal/poll"
	"vulnradar/internal/schedule"
	"vulnradar/internal/settings"
	"vulnradar/internal/store"
	"vulnradar/internal/web"
)

// version is set at release build time with -ldflags "-X main.version=v1.2.3".
var version = "dev"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println("VulnRadar", version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	log.Info("starting VulnRadar", "version", version)
	if err := run(log); err != nil {
		log.Error("VulnRadar stopped", "err", err)
		waitBeforeClosing()
		os.Exit(1)
	}
}

// waitBeforeClosing keeps a double-clicked Windows console open so the error can be read.
func waitBeforeClosing() {
	if runtime.GOOS != "windows" {
		return
	}
	fmt.Print("\nPress Enter to close this window.")
	_, _ = fmt.Scanln() // returns at once when there is no console input
}

func run(log *slog.Logger) error {
	if n, err := config.LoadDotEnv(config.DotEnvFile); err != nil {
		return err
	} else if n > 0 {
		log.Info("read settings from .env", "values", n)
	}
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
		HTTP:      httpx.NewClient(config.HTTPClientTimeout),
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
		GitHub: rt, Features: rt.GitHubWrite,
		Fixer: &fix.Fixer{GitHub: rt, HTTP: httpx.NewClient(config.HTTPClientTimeout)},
	}
	poller := &poll.Poller{
		GitHub: rt.GitHub, Store: db, SelectLockfiles: registry.Select, Log: log,
		PRChecks: func() bool { return rt.GitHubWrite().PRChecks },
	}
	rt.Poller = poller
	syncer := &osv.Syncer{
		Store:      db,
		HTTP:       httpx.NewClient(config.LargeDownloadTimeout),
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
		schedule.Run(ctx, boot.PollInterval, config.SyncRetryMinDelay, func() error {
			res, err := poller.Poll(ctx)
			if err != nil && ctx.Err() == nil {
				log.Warn("check github repos (will retry)", "err", err)
			}
			if res != (poll.Result{}) {
				log.Info("github repos checked", "added", res.Added, "removed", res.Removed, "lockfiles_changed", res.Changed)
			}
			return err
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

// runSyncLoop syncs OSV now and then every interval, queueing impact jobs for changed advisories.
func runSyncLoop(ctx context.Context, syncer *osv.Syncer, eng *engine.Engine, db *store.Store, interval time.Duration, log *slog.Logger) {
	schedule.Run(ctx, interval, config.SyncRetryMinDelay, func() error {
		res, err := syncer.Sync(ctx)
		if err != nil {
			if ctx.Err() == nil {
				log.Error("advisory sync failed (will retry soon)", "err", err)
			}
			return err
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
		return nil
	})
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand never fails on supported platforms
	return hex.EncodeToString(b)
}
