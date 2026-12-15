package main

import (
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestShutdownAll_ParallelListenersAndOrderedCleanup(t *testing.T) {
	hc, _ := newTestHealthChecker(t, 1)
	hc.SetReady(true)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	entered := make(chan string, 3)
	release := make(chan struct{})

	var listenersDone atomic.Bool
	var maintStopped atomic.Bool
	var backupStopped atomic.Bool
	var order []string
	var orderMu sync.Mutex
	record := func(event string) {
		orderMu.Lock()
		order = append(order, event)
		orderMu.Unlock()
	}

	var listenersCount atomic.Int32
	waitListener := func(name string) {
		entered <- name
		<-release
		record(name)
		if listenersCount.Add(1) == 3 {
			listenersDone.Store(true)
		}
	}

	shutdownS3 := func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("shutdownS3 ctx must carry shutdown deadline")
		}
		waitListener("s3")
		return nil
	}
	shutdownAdmin := func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("shutdownAdmin ctx must carry shutdown deadline")
		}
		waitListener("admin")
		return nil
	}
	shutdownNative := func() error {
		waitListener("native")
		return nil
	}

	stopMaintenance := func() {
		if !listenersDone.Load() {
			t.Error("stopMaintenance called before all listeners finished draining")
		}
		maintStopped.Store(true)
		record("maintenance")
	}

	backupDone := make(chan struct{})
	var backupWG sync.WaitGroup
	backupWG.Go(func() {
		<-backupDone
		if !listenersDone.Load() {
			t.Error("backup loop stopped before all listeners finished draining")
		}
		backupStopped.Store(true)
		record("backup")
	})

	done := make(chan struct{})
	go func() {
		shutdownAll(log, hc, shutdownAdmin, shutdownS3, shutdownNative, stopMaintenance, backupDone, &backupWG)
		close(done)
	}()

	// All three listener shutdowns must enter concurrently before any returns.
	seen := make(map[string]bool, 3)
	deadline := time.After(2 * time.Second)
	for len(seen) < 3 {
		select {
		case name := <-entered:
			seen[name] = true
		case <-deadline:
			t.Fatalf("listeners did not start shutting down in parallel; entered=%v", seen)
		}
	}

	// Readiness must already be false while listeners are draining.
	if hc.IsReady() {
		t.Fatal("hc.IsReady() must be false immediately on shutdown")
	}

	close(release)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdownAll did not return promptly")
	}

	if hc.IsReady() {
		t.Fatal("hc.IsReady() must remain false after shutdownAll")
	}
	if !maintStopped.Load() {
		t.Fatal("stopMaintenance did not complete before shutdownAll returned")
	}
	if !backupStopped.Load() {
		t.Fatal("backupWG did not complete before shutdownAll returned")
	}
	if len(order) != 5 {
		t.Fatalf("unexpected shutdown event count %d: %v", len(order), order)
	}
}

func TestBuildAdminMux_BlocksMutatingAdminCallsUntilReady(t *testing.T) {
	l := newAdminListener(t, slog.LevelInfo, nil)
	l.hc.SetReady(false)
	admin := "Bearer " + listenerAdminToken

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/_jay/accounts", `{"name":"during-recovery"}`},
		{http.MethodPut, "/_jay/buckets/any/visibility", `{"visibility":"public"}`},
		{http.MethodDelete, "/_jay/tokens/nonexistent", ""},
	} {
		w := l.call(t, tc.method, tc.path, tc.body, admin)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s while not ready: got %d, want 503 (%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
		var payload map[string]string
		if err := jsonv2.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("%s %s body is not JSON (%q): %v", tc.method, tc.path, w.Body.String(), err)
		}
		if payload["error"] != "startup recovery in progress" {
			t.Fatalf("%s %s error = %q, want %q", tc.method, tc.path, payload["error"], "startup recovery in progress")
		}
	}

	// GET inspection, /metrics, and /health/live remain operational during recovery.
	for _, path := range []string{"/_jay/tokens", "/metrics", healthLivePath} {
		w := l.call(t, http.MethodGet, path, "", admin)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s while not ready: got %d, want 200 (%s)", path, w.Code, w.Body.String())
		}
	}

	// Once ready, mutating admin calls succeed.
	l.hc.SetReady(true)
	w := l.call(t, http.MethodPost, "/_jay/accounts", `{"name":"after-recovery"}`, admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("POST /_jay/accounts when ready: got %d, want 201 (%s)", w.Code, w.Body.String())
	}
}
