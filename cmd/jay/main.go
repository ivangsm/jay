package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ivangsm/jay/admin"
	"github.com/ivangsm/jay/api"
	"github.com/ivangsm/jay/auth"
	"github.com/ivangsm/jay/internal/cli"
	"github.com/ivangsm/jay/internal/version"
	"github.com/ivangsm/jay/maintenance"
	"github.com/ivangsm/jay/meta"
	jayproto "github.com/ivangsm/jay/proto"
	"github.com/ivangsm/jay/recovery"
	"github.com/ivangsm/jay/store"
)

// minSecretLen is the minimum acceptable length (in bytes) for sensitive env
// secrets. 32 chars of high-entropy input (e.g. `openssl rand -base64 32`)
// leaves comfortable margin against online brute force even if the hash ever
// leaks. Secrets have no default: anything shorter is operator error and the
// process refuses to boot.
const minSecretLen = 32

// Backup retention policy: keep 24 backups, prune those older than 7 days.
const backupRetentionDays = 7
const backupPruneMinCount = 3

// Background loop cadences and the shutdown budget.
const (
	backupInterval  = 1 * time.Hour
	gcInterval      = 15 * time.Minute
	shutdownTimeout = 20 * time.Second

	// abortShutdownTimeout is the shorter budget used when a listener fails to
	// bind and the process is exiting anyway.
	abortShutdownTimeout = 5 * time.Second
)

func main() {
	// A known subcommand turns the binary into a client; anything else — no
	// arguments, or only flags like --config-file — starts the server, which
	// is what the container ENTRYPOINT depends on.
	if len(os.Args) > 1 && cli.IsCommand(os.Args[1]) {
		os.Exit(runClient(os.Args[1:]))
	}

	cfg := mustLoadConfig()

	log := setupLogging(cfg.LogLevel)

	// version and commit come from -ldflags (see the Dockerfile). This line is
	// the only way to tell which binary is running.
	log.Info("jay: starting",
		"version", version.Version,
		"commit", version.Commit,
		"data_dir", cfg.DataDir,
		"listen", cfg.ListenAddr,
		"admin", cfg.AdminAddr,
		"native", nativeAddrForLog(cfg.NativeAddr),
	)
	announceMetricsAccess(cfg, log)
	announceConsole(cfg, log)

	// Open metadata database
	dbPath := filepath.Join(cfg.DataDir, "meta", "jay.db")
	db, err := meta.Open(dbPath)
	if err != nil {
		log.Error("failed to open metadata db", "err", err)
		os.Exit(1)
	}
	defer func() { _ = db.Close() }()

	// JAY_SIGNING_SECRET is guaranteed non-empty and >= minSecretLen by the
	// fail-fast at the top of main().
	db.SetSigningSecret(cfg.SigningSecret)
	migrated, err := db.MigrateTokenSecrets()
	if err != nil {
		log.Error("failed to migrate token secrets", "err", err)
		os.Exit(1)
	}
	if migrated > 0 {
		log.Info("migrated token secrets to encrypted format", "count", migrated)
	}

	// Initialize object store
	st, err := store.New(cfg.DataDir)
	if err != nil {
		log.Error("failed to initialize store", "err", err)
		os.Exit(1)
	}

	// Health checker (not ready until recovery completes). Beyond the ready
	// flag it probes bbolt and free disk space on every readiness request, and
	// it reports what this instance actually has a recovery path for.
	hc := NewHealthChecker(db, cfg.DataDir, cfg.MinFreeBytes, describeDurability(cfg, log))

	au := auth.New(db)
	metrics := maintenance.NewMetrics()

	// meta cannot import maintenance — that would be a cycle — so the
	// unreadable-record counter is wired up from here. Without it, a jay.db
	// quietly degrading would only ever show up in the logs.
	db.SetDecodeFailureHook(func(bucket, key string) {
		metrics.RecordMetadataDecodeFailure()
	})

	// Invalidate auth cache whenever a token is revoked/updated at the meta
	// layer so the 5-minute cache TTL can't keep a killed token alive.
	// Wired before the admin listener and recovery start so no request or
	// recovery mutation can bypass it.
	db.SetTokenInvalidateHook(au.InvalidateToken)

	// Surface fsync failures to the metrics counter so operators can alert on
	// durability loss without grepping logs.
	st.SetFsyncErrorHook(func(err error) { metrics.RecordFsyncFailure() })

	// Building the S3 handler touches no disk, so it is safe before recovery.
	// The console dispatches into it, which is why it exists this early.
	s3Handler := newS3Handler(cfg, db, st, au, log, metrics)
	defer s3Handler.Close()

	adminMux, adminHandler, err := buildAdminMux(cfg, db, st, au, metrics, hc, log, s3Handler)
	if err != nil {
		log.Error("failed to build admin listener", "err", err)
		os.Exit(1)
	}
	defer func() { _ = adminHandler.Close() }()

	// The admin listener binds BEFORE recovery so probes get a 503 rather than
	// ECONNREFUSED while recovery is in flight on a large store.
	shutdownAdmin, err := startServer(cfg.AdminAddr, adminMux, log, "admin", cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		log.Error("failed to start admin server", "err", err)
		os.Exit(1)
	}

	// Run startup recovery
	if err := recovery.RunWithMetrics(db, st, log, metrics); err != nil {
		log.Error("recovery failed", "err", err)
		os.Exit(1)
	}

	// Seed token from env vars (idempotent)
	if err := runSeed(cfg, db, log); err != nil {
		log.Error("seed failed", "err", err)
		os.Exit(1)
	}

	stopMaintenance := startMaintenance(cfg, db, st, log, metrics)
	defer stopMaintenance()

	backupDone, backupWG := startBackupLoop(db, cfg, log)

	shutdownS3, shutdownNative := startDataListeners(cfg, db, st, au, s3Handler, log, metrics, shutdownAdmin)

	// All listeners are bound — mark the service as ready
	hc.SetReady(true)

	// Wait for signal
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	shutdownAll(log, hc, shutdownAdmin, shutdownS3, shutdownNative, stopMaintenance, backupDone, backupWG)
}

// nativeAddrForLog renders the native listen address for the startup line. An
// empty address is the off switch, and printing it as "" reads like a value
// that failed to load rather than a listener that was asked not to exist.
func nativeAddrForLog(addr string) string {
	if addr == "" {
		return "disabled"
	}
	return addr
}

// runClient resolves the connection settings through the same config pipeline
// the server uses — env > YAML > defaults, every key registered in bindings()
// — and hands them to the subcommand. It deliberately does NOT go through
// mustLoadConfig: `jay ls` has no business demanding the server's admin token
// and signing secret.
func runClient(args []string) int {
	// Config problems are reported by the command itself; a client run must
	// not print server-side YAML conflict warnings over its output.
	quiet := slog.New(slog.NewJSONHandler(io.Discard, nil))

	cfg, err := LoadConfigFromSources(os.Getenv("JAY_CONFIG_FILE"), quiet)
	if err != nil {
		fmt.Fprintf(os.Stderr, "jay: %v\n", err)
		return 1
	}

	return cli.Run(cli.Options{
		Addr:        cfg.NativeAddr,
		TokenID:     cfg.ClientTokenID,
		TokenSecret: cfg.ClientTokenSecret,
	}, args)
}

// mustLoadConfig reads the configuration and refuses to continue if anything
// about it is unsafe.
//
// Every check here is fail-fast on purpose: a jay that boots with a weak admin
// token, or with two of the three seed-token fields set, is worse than one that
// does not boot — the first looks healthy while handing out credentials that do
// not work.
func mustLoadConfig() Config {
	// An empty --config-file preserves the legacy env-only path. JAY_CONFIG_FILE
	// is honoured as a fallback so container runtimes that only inject env vars
	// can still point jay at a mounted YAML file; the flag wins over the env var.
	var configFile string
	flag.StringVar(&configFile, "config-file", "", "Path to YAML config file (optional)")
	flag.Parse()
	if configFile == "" {
		configFile = os.Getenv("JAY_CONFIG_FILE")
	}

	// Bootstrap logger: LoadConfigFromSources emits slog.Warn on YAML/env
	// conflicts, so it needs a real logger before cfg.LogLevel is even known.
	bootstrapLog := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := LoadConfigFromSources(configFile, bootstrapLog)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	// Secrets are checked AFTER the load so YAML-provided ones are honoured.
	// A missing secret has no default: the service must fail to start.
	if len(cfg.AdminToken) < minSecretLen {
		log.Fatalf("JAY_ADMIN_TOKEN (or admin_token in YAML) must be set and at least %d chars", minSecretLen)
	}
	if len(cfg.SigningSecret) < minSecretLen {
		log.Fatalf("JAY_SIGNING_SECRET (or signing_secret in YAML) must be set and at least %d chars", minSecretLen)
	}
	if err := checkMetricsAccess(cfg); err != nil {
		log.Fatalf("%v", err)
	}

	// All three seed fields or none. A partial configuration is operator error:
	// it would seed nothing while looking like it seeded something.
	seedSet := 0
	for _, field := range []string{cfg.SeedTokenAccount, cfg.SeedTokenID, cfg.SeedTokenSecret} {
		if field != "" {
			seedSet++
		}
	}
	if seedSet != 0 && seedSet != 3 {
		log.Fatalf("seed token config must have all three fields (account, id, secret) or none")
	}

	return cfg
}

// setupLogging builds the process logger, replacing the bootstrap one for the
// rest of the process lifetime. An unrecognised level falls back to info rather
// than aborting: running without logs is worse than running at the wrong level.
func setupLogging(logLevel string) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(logLevel) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
}

// describeDurability logs, at startup, what this instance has a recovery path
// for. The warning about the snapshot directory sharing a filesystem with the
// data fires only when it does (the default layout); the line about object
// bytes having no backup fires on every boot, because it is true on every boot.
func describeDurability(cfg Config, log *slog.Logger) Durability {
	sameFS, err := maintenance.EnsureBackupDir(cfg.DataDir, cfg.MetadataBackupDir)
	problem := ""
	if err != nil {
		// Not fatal: the snapshot loop reports its own failures. But the answer
		// degrades to the unsafe side — an isolation check that could not run
		// must never come back as "isolated".
		problem = err.Error()
		sameFS = true
		log.Error("durability: could not determine whether the snapshot directory is isolated",
			"err", err, "path", cfg.MetadataBackupDir,
			"detail", "assuming it is not, which is the safe assumption to report")
	}

	log.Info("durability: object bytes are not backed up by jay",
		"covered", maintenance.SnapshotCovers,
		"not_covered", maintenance.SnapshotOmits,
		"detail", "restore procedure: https://ivangsm.github.io/jay/guides/backup-and-restore/")

	if sameFS && problem == "" {
		log.Warn("durability: metadata snapshots share a filesystem with the data they protect",
			"data_dir", cfg.DataDir,
			"metadata_backup_dir", cfg.MetadataBackupDir,
			"detail", "one disk failure takes the database and every snapshot of it; set JAY_METADATA_BACKUP_DIR to a separate volume")
	}

	return Durability{
		MetadataBackup:       "hourly verified snapshot of " + maintenance.SnapshotCovers,
		ObjectBytesBackup:    "none — " + maintenance.SnapshotOmits,
		MetadataBackupDir:    cfg.MetadataBackupDir,
		SharesDataFilesystem: sameFS,
		Problem:              problem,
	}
}

// startBackupLoop runs hourly bbolt snapshots and prunes the old ones.
//
// Returns the stop channel and its WaitGroup: closing the channel only signals
// the goroutine, and the caller has to wait for it to actually exit — an
// in-flight Run() would otherwise race the deferred bbolt.Close.
func startBackupLoop(db *meta.DB, cfg Config, log *slog.Logger) (chan struct{}, *sync.WaitGroup) {
	backupMgr := maintenance.NewBackupManager(db, cfg.MetadataBackupDir, cfg.DataDir, log)
	done := make(chan struct{})

	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(backupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if _, err := backupMgr.Run(); err != nil {
					log.Error("backup failed", "err", err)
				}
				if _, err := backupMgr.Prune(backupRetentionDays*24*time.Hour, backupPruneMinCount); err != nil {
					log.Error("backup prune failed", "err", err)
				}
			}
		}
	})
	return done, &wg
}

// shutdownAll tears the process down in order:
//  1. Mark health readiness false immediately so load balancers stop routing.
//  2. Drain all active listeners (S3, native, admin) in parallel under one
//     20s budget (leaving headroom inside Docker's 30s stop_grace_period).
//  3. Stop maintenance (GC, scrubber) and the backup loop explicitly before
//     returning so every goroutine touching bbolt has exited prior to the
//     deferred db.Close().
func shutdownAll(
	log *slog.Logger,
	hc *HealthChecker,
	shutdownAdmin, shutdownS3 func(context.Context) error,
	shutdownNative func() error,
	stopMaintenance func(),
	backupDone chan struct{},
	backupWG *sync.WaitGroup,
) {
	if hc != nil {
		hc.SetReady(false)
	}
	log.Info("jay: shutting down")

	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	var listenersWG sync.WaitGroup
	if shutdownS3 != nil {
		listenersWG.Go(func() {
			if err := shutdownS3(ctx); err != nil {
				log.Error("s3 server shutdown error", "err", err)
			}
		})
	}
	if shutdownAdmin != nil {
		listenersWG.Go(func() {
			if err := shutdownAdmin(ctx); err != nil {
				log.Error("admin server shutdown error", "err", err)
			}
		})
	}
	// The native server's shutdown takes no context, so bound it by the same
	// shared budget rather than hanging the process forever.
	if shutdownNative != nil {
		nativeDone := make(chan struct{})
		go func() {
			defer close(nativeDone)
			if err := shutdownNative(); err != nil {
				log.Error("native server shutdown error", "err", err)
			}
		}()
		listenersWG.Go(func() {
			select {
			case <-nativeDone:
			case <-ctx.Done():
				log.Warn("native server shutdown timed out")
			}
		})
	}
	listenersWG.Wait()

	if stopMaintenance != nil {
		stopMaintenance()
	}
	if backupDone != nil {
		close(backupDone)
	}
	if backupWG != nil {
		backupWG.Wait()
	}

	log.Info("jay: stopped")
}

// The health probes. They are declared once because two things need them: the
// mux that serves them and the access log that keeps them at DEBUG.
const (
	healthPath      = "/health"
	healthLivePath  = "/health/live"
	healthReadyPath = "/health/ready"
)

// buildAdminMux assembles the admin API, the Prometheus endpoint, its health
// probes and pprof, all on the admin port, and wraps the lot in the admin
// access log (admin.Handler.Trace): every request on this listener gets a
// request ID and a line, whichever of them answers it.
//
// Health lives here rather than on the S3 port on purpose: the readiness probe
// reports internal state — bbolt responsiveness and free disk — and that is not
// something to expose on a listener meant for object traffic.
func buildAdminMux(
	cfg Config, db *meta.DB, st *store.Store, au *auth.Auth,
	metrics *maintenance.Metrics, hc *HealthChecker, log *slog.Logger,
	s3Handler http.Handler,
) (http.Handler, *admin.Handler, error) {
	tlsEnabled := cfg.TLSCert != "" && cfg.TLSKey != ""
	adminHandler := admin.NewHandler(admin.AdminConfig{
		DB:            db,
		Store:         st,
		Auth:          au,
		AdminToken:    cfg.AdminToken,
		MetricsToken:  cfg.MetricsToken,
		MetricsPublic: cfg.MetricsPublic,
		ExtraMetrics: func() []maintenance.MetricFamily {
			return append(hc.MetricFamilies(), buildInfoFamily())
		},
		Log:           log,
		Metrics:       metrics,
		SigningSecret: cfg.SigningSecret,
		ListenAddr:    cfg.ListenAddr,
		TLSEnabled:    tlsEnabled,
	})

	mux := http.NewServeMux()
	mux.Handle("/_jay/", requireReadyForMutations(hc, adminHandler))
	mux.Handle("/metrics", adminHandler.PrometheusHandler())
	mountPprof(mux, adminHandler.RequireAdmin)
	mux.HandleFunc(healthPath, hc.ReadinessHandler)
	mux.HandleFunc(healthLivePath, hc.LivenessHandler)
	mux.HandleFunc(healthReadyPath, hc.ReadinessHandler)

	// The web console. Disabled, it still owns /console and answers 404 with
	// the way to turn it on; "/" is claimed only when it is enabled, so a
	// disabled jay keeps answering 404 there as it always did.
	consoleHandler, err := buildConsole(cfg, adminHandler, s3Handler, db, hc, log)
	if err != nil {
		_ = adminHandler.Close()
		return nil, nil, fmt.Errorf("web console: %w", err)
	}
	mux.Handle("/console", consoleHandler)
	mux.Handle("/console/", consoleHandler)
	if cfg.ConsoleEnabled {
		mux.Handle("/{$}", consoleHandler.RootRedirect())
	}

	return adminHandler.Trace(mux, healthPath, healthLivePath, healthReadyPath), adminHandler, nil
}

// requireReadyForMutations rejects mutating admin API requests with 503
// while startup recovery is still running (or after shutdown readiness drops),
// keeping GET inspection, /metrics, and /health* endpoints available.
func requireReadyForMutations(hc *HealthChecker, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
			if hc != nil && !hc.IsReady() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"startup recovery in progress"}`))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// startMaintenance starts the background jobs that keep the store honest:
// integrity scrubbing and garbage collection.
//
// Returns an idempotent function that stops them, which the caller calls on
// shutdown (and may defer for early-exit error paths).
func startMaintenance(
	cfg Config, db *meta.DB, st *store.Store, log *slog.Logger, metrics *maintenance.Metrics,
) func() {
	scrubber := maintenance.NewScrubber(db, st, log, cfg.ScrubInterval, cfg.ScrubBytesPerSec, cfg.ScrubMaxPerRun)
	// Must be set before Start: the scrub goroutines read the field without
	// synchronisation.
	scrubber.SetMetrics(metrics)
	scrubber.Start()

	// The GC also reclaims expired multipart uploads — both the bbolt record and
	// the parts on disk. Deletion notifications wake it immediately instead of
	// leaving freed bytes until the next tick.
	gc := maintenance.NewGC(cfg.DataDir, db, st, log, gcInterval)
	db.SetDeletionHook(gc.NotifyDeletion)
	gc.Start()

	var once sync.Once
	return func() {
		once.Do(func() {
			gc.Stop()
			scrubber.Stop()
		})
	}
}

// newS3Handler builds the S3-compatible handler. It is separate from
// startDataListeners because the web console dispatches into the same handler
// from the admin listener.
func newS3Handler(
	cfg Config, db *meta.DB, st *store.Store, au *auth.Auth,
	log *slog.Logger, metrics *maintenance.Metrics,
) *api.Handler {
	var rlCfg *api.RateLimiterConfig
	if cfg.RateLimit > 0 {
		rlCfg = &api.RateLimiterConfig{Rate: cfg.RateLimit, Burst: cfg.RateBurst}
	}

	s3Handler := api.NewHandler(db, st, au, log, metrics, cfg.SigningSecret, rlCfg)
	s3Handler.SetTrustProxyHeaders(cfg.TrustProxyHeaders)
	s3Handler.SetMaxObjectSize(cfg.MaxObjectSize)
	return s3Handler
}

// startDataListeners binds the two surfaces that serve object traffic: the
// S3-compatible HTTP API and the native TCP protocol.
//
// The native listener is optional — an empty JAY_NATIVE_ADDR disables it — and
// its shutdown function comes back nil in that case.
//
// If either fails to bind, the admin listener that is already up is torn down
// before exiting: leaving it accepting probes for a process that is about to die
// would report a service that does not exist.
func startDataListeners(
	cfg Config, db *meta.DB, st *store.Store, au *auth.Auth, s3Handler *api.Handler,
	log *slog.Logger, metrics *maintenance.Metrics,
	shutdownAdmin func(context.Context) error,
) (shutdownS3 func(context.Context) error, shutdownNative func() error) {
	shutdownS3, err := startServer(cfg.ListenAddr, s3Handler, log, "s3", cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		log.Error("failed to start s3 server", "err", err)
		abortStartup(shutdownAdmin)
	}

	if cfg.NativeAddr == "" {
		// Said out loud, because the alternative reading of a missing
		// "native server listening" line is "it failed to start".
		log.Info("native server disabled", "reason", "native_addr is empty")
		return shutdownS3, nil
	}

	// cfg.RateLimit goes in as the float it is. It used to be truncated with
	// int(), which turned JAY_RATE_LIMIT=0.5 into 0 — no limit at all on this
	// transport — while the S3 API applied it.
	nativeServer := jayproto.NewServer(db, st, au, log, metrics, cfg.RateLimit, cfg.RateBurst)
	nativeServer.SetMaxObjectSize(cfg.MaxObjectSize)
	nativeServer.SetMaxConns(cfg.NativeMaxConns)
	nativeServer.SetTokenBytesPerSec(cfg.NativeTokenBytesPerSec)

	nativeTLS, err := nativeTLSConfig(cfg)
	if err != nil {
		// Refusing to start is the point. The native handshake sends the token
		// secret in the clear, so a half-configured TLS pair that fell back to
		// plaintext would publish the credential of every client that connects
		// while looking, from the outside, exactly like a working server.
		log.Error("native TLS is misconfigured", "err", err)
		abortStartup(shutdownAdmin, func(ctx context.Context) error { return shutdownS3(ctx) })
	}
	if nativeTLS != nil {
		nativeServer.SetTLSConfig(nativeTLS)
	} else {
		log.Warn("native protocol is serving in the clear",
			"detail", "the handshake sends token_id:secret unencrypted; keep this listener on a private network or set JAY_NATIVE_TLS_CERT and JAY_NATIVE_TLS_KEY")
	}

	shutdownNative, err = nativeServer.ListenAndServe(cfg.NativeAddr)
	if err != nil {
		log.Error("failed to start native server", "err", err)
		abortStartup(shutdownAdmin, func(ctx context.Context) error { return shutdownS3(ctx) })
	}

	return shutdownS3, shutdownNative
}

// abortStartup closes whatever listeners are already up and exits. Used when a
// later listener fails to bind: a half-started jay must not stay half-up.
func abortStartup(shutdowns ...func(context.Context) error) {
	ctx, cancel := context.WithTimeout(context.Background(), abortShutdownTimeout)
	for _, shutdown := range shutdowns {
		_ = shutdown(ctx)
	}
	cancel()
	os.Exit(1)
}
