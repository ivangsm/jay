package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ivangsm/jay/meta"
)

func TestStartServerReturnsBindError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	shutdown, err := startServer(ln.Addr().String(), http.NewServeMux(), log, "test", "", "")
	if err == nil {
		if shutdown != nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = shutdown(ctx)
			cancel()
		}
		t.Fatal("expected bind error")
	}
	if shutdown != nil {
		t.Fatal("shutdown function should be nil when bind fails")
	}
}

func TestStartServerBindsSynchronously(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	shutdown, err := startServer("127.0.0.1:0", http.NewServeMux(), log, "test", "", "")
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	if shutdown == nil {
		t.Fatal("missing shutdown function")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestStartServer_HalfConfiguredTLSFailsSynchronously(t *testing.T) {
	certPath, keyPath := writeTestKeyPair(t)

	for _, tc := range []struct {
		name string
		cert string
		key  string
	}{
		{"cert without key", certPath, ""},
		{"key without cert", "", keyPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := &syncBuffer{}
			log := slog.New(slog.NewJSONHandler(buf, nil))
			shutdown, err := startServer("127.0.0.1:0", http.NewServeMux(), log, "test", tc.cert, tc.key)
			if err == nil {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				_ = shutdown(ctx)
				cancel()
				t.Fatal("expected error for half-configured TLS, must not fall back to plaintext")
			}
			if shutdown != nil {
				t.Fatal("shutdown should be nil when TLS setup fails")
			}
			if strings.Contains(buf.String(), "server listening") {
				t.Fatalf("must not announce listening when TLS setup fails: %s", buf.String())
			}
		})
	}
}

func TestStartServer_InvalidTLSFilesFailSynchronously(t *testing.T) {
	dir := t.TempDir()
	badCert := filepath.Join(dir, "bad-cert.pem")
	badKey := filepath.Join(dir, "bad-key.pem")
	if err := os.WriteFile(badCert, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badKey, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		cert string
		key  string
	}{
		{"missing files", filepath.Join(dir, "missing.crt"), filepath.Join(dir, "missing.key")},
		{"corrupt files", badCert, badKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := &syncBuffer{}
			log := slog.New(slog.NewJSONHandler(buf, nil))
			shutdown, err := startServer("127.0.0.1:0", http.NewServeMux(), log, "test", tc.cert, tc.key)
			if err == nil {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				_ = shutdown(ctx)
				cancel()
				t.Fatal("expected synchronous error for invalid TLS cert/key")
			}
			if shutdown != nil {
				t.Fatal("shutdown should be nil when TLS load fails")
			}
			if strings.Contains(buf.String(), "server listening") {
				t.Fatalf("must not announce listening before TLS cert loads: %s", buf.String())
			}
		})
	}
}

func TestStartServer_ValidTLSStartsCleanly(t *testing.T) {
	certPath, keyPath := writeTestKeyPair(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	shutdown, err := startServer("127.0.0.1:0", http.NewServeMux(), log, "test", certPath, keyPath)
	if err != nil {
		t.Fatalf("start TLS server: %v", err)
	}
	if shutdown == nil {
		t.Fatal("missing shutdown function")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

// ── HealthChecker ────────────────────────────────────────────────────────────

// newTestHealthChecker returns a HealthChecker backed by a real bbolt DB in a
// temp dir. The returned meta.DB is registered for cleanup.
func newTestHealthChecker(t *testing.T, minFreeBytes int64) (*HealthChecker, *meta.DB) {
	t.Helper()
	dir := t.TempDir()
	db, err := meta.Open(filepath.Join(dir, "meta", "jay.db"))
	if err != nil {
		t.Fatalf("open meta db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	durability := describeDurability(Config{
		DataDir:           dir,
		MetadataBackupDir: filepath.Join(dir, "backups"),
	}, log)
	return NewHealthChecker(db, dir, minFreeBytes, durability), db
}

func readiness(t *testing.T, hc *HealthChecker) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	hc.ReadinessHandler(rec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	return rec.Code, rec.Body.String()
}

func TestReadinessHandler_NotReadyBeforeRecovery(t *testing.T) {
	hc, _ := newTestHealthChecker(t, 0)

	code, body := readiness(t, hc)
	if code != http.StatusServiceUnavailable {
		t.Errorf("status: got %d, want 503", code)
	}
	if !strings.Contains(body, "recovery in progress") {
		t.Errorf("body should mention recovery, got %q", body)
	}
}

func TestReadinessHandler_ReadyWithHealthyDBAndDisk(t *testing.T) {
	hc, _ := newTestHealthChecker(t, 1) // 1 byte free is always satisfiable
	hc.SetReady(true)

	code, body := readiness(t, hc)
	if code != http.StatusOK {
		t.Errorf("status: got %d, want 200 (body %q)", code, body)
	}
	if !strings.Contains(body, `"ready"`) {
		t.Errorf("body should report ready, got %q", body)
	}
}

func TestReadinessHandler_ClosedDBReports503(t *testing.T) {
	hc, db := newTestHealthChecker(t, 0)
	hc.SetReady(true)
	_ = db.Close()

	code, body := readiness(t, hc)
	if code != http.StatusServiceUnavailable {
		t.Errorf("status: got %d, want 503 (body %q)", code, body)
	}
	if !strings.Contains(body, "metadata db check failed") {
		t.Errorf("body should mention db check failure, got %q", body)
	}
}

func TestReadinessHandler_LowDiskSpaceReports503(t *testing.T) {
	// Threshold no filesystem can satisfy forces the low-disk branch.
	hc, _ := newTestHealthChecker(t, 1<<62)
	hc.SetReady(true)

	code, body := readiness(t, hc)
	if code != http.StatusServiceUnavailable {
		t.Errorf("status: got %d, want 503 (body %q)", code, body)
	}
	if !strings.Contains(body, "low disk space") {
		t.Errorf("body should mention low disk space, got %q", body)
	}
}

// The readiness payload has to say that object bytes have no backup: the
// hourly metadata snapshot is the only one jay takes.
func TestReadinessHandler_ReportsThatObjectBytesAreNotBackedUp(t *testing.T) {
	hc, _ := newTestHealthChecker(t, 1)
	hc.SetReady(true)

	code, body := readiness(t, hc)
	if code != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %q)", code, body)
	}
	if !strings.Contains(body, `"object_bytes_backup":"none`) {
		t.Errorf("readiness must state that object bytes have no backup, got %q", body)
	}
	if !strings.Contains(body, `"metadata_backup_shares_data_filesystem":true`) {
		t.Errorf("the default layout shares a filesystem and must say so, got %q", body)
	}
}

// An isolation check that cannot run must degrade to the unsafe answer: a
// backup directory jay could not even create is not an isolated one.
func TestDescribeDurability_UnknownIsolationDegradesToShared(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// A path under a regular file cannot be created, so the check has no answer.
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}

	d := describeDurability(Config{
		DataDir:           t.TempDir(),
		MetadataBackupDir: filepath.Join(blocker, "backups"),
	}, log)

	if !d.SharesDataFilesystem {
		t.Error("an unanswerable isolation check must report the unsafe answer, not the comfortable one")
	}
	if d.Problem == "" {
		t.Error("the payload must say why the answer is an assumption")
	}
}

// A 503 must carry the same block. An operator looking at a failing probe is
// exactly the one about to ask what they can restore.
func TestReadinessHandler_NotReadyStillReportsDurability(t *testing.T) {
	hc, _ := newTestHealthChecker(t, 0) // never marked ready

	code, body := readiness(t, hc)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("status: got %d, want 503", code)
	}
	if !strings.Contains(body, `"durability"`) {
		t.Errorf("a 503 must still carry the durability block, got %q", body)
	}
	if !strings.Contains(body, "recovery in progress") {
		t.Errorf("the 503 reason must survive the payload change, got %q", body)
	}
}

func TestReadinessHandler_DiskCheckDisabledWithZeroThreshold(t *testing.T) {
	hc, _ := newTestHealthChecker(t, 0)
	hc.SetReady(true)

	code, _ := readiness(t, hc)
	if code != http.StatusOK {
		t.Errorf("status: got %d, want 200 when min_free_bytes=0", code)
	}
}

func TestLivenessHandler_AlwaysOK(t *testing.T) {
	hc, _ := newTestHealthChecker(t, 0)
	// Never marked ready — liveness must still be 200.
	rec := httptest.NewRecorder()
	hc.LivenessHandler(rec, httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("status: got %d, want 200", rec.Code)
	}
}

func TestHealthChecker_PingDBSingleflightCoalescesConcurrentCalls(t *testing.T) {
	hc, _ := newTestHealthChecker(t, 0)
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	hc.pingFn = func() error {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return nil
	}

	const workers = 20
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			errs <- hc.pingDB(2 * time.Second)
		}()
	}

	<-started
	// Allow sibling goroutines to enter pingDB and join the in-flight call.
	time.Sleep(15 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	if got := calls.Load(); got != 1 {
		t.Fatalf("pingFn called %d times across %d concurrent probes, want 1", got, workers)
	}
	for err := range errs {
		if err != nil {
			t.Fatalf("unexpected pingDB error: %v", err)
		}
	}
}

func TestHealthChecker_PingDBSingleflightTimeoutDoesNotPileUp(t *testing.T) {
	hc, _ := newTestHealthChecker(t, 0)
	var calls atomic.Int32
	release := make(chan struct{})
	finished := make(chan struct{})
	hc.pingFn = func() error {
		n := calls.Add(1)
		if n == 1 {
			<-release
			close(finished)
		}
		return nil
	}

	if err := hc.pingDB(20 * time.Millisecond); err == nil {
		t.Fatal("expected first ping to time out")
	}
	// A second probe while the first is still wedged must share the flight,
	// not spawn another db.View goroutine.
	if err := hc.pingDB(20 * time.Millisecond); err == nil {
		t.Fatal("expected second ping to time out")
	}
	if got := calls.Load(); got != 1 {
		close(release)
		t.Fatalf("wedged DB triggered %d concurrent flights, want 1", got)
	}

	close(release)
	<-finished
	// Give the goroutine a moment to clear pingInFlight after closing finished.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		hc.pingMu.Lock()
		inFlight := hc.pingInFlight != nil
		hc.pingMu.Unlock()
		if !inFlight {
			break
		}
		time.Sleep(time.Millisecond)
	}

	if err := hc.pingDB(time.Second); err != nil {
		t.Fatalf("subsequent ping after recovery failed: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 total flights after recovery, got %d", got)
	}
}
