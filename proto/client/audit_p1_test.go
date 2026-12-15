package client

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/ivangsm/jay/proto"
)

func TestConnReaderClose_BoundedDrainDropsOversizedOrTimedOut(t *testing.T) {
	t.Run("oversized unread tail drops connection without draining", func(t *testing.T) {
		const bodyLen = int64(proto.MaxDrainSize) + 4096
		fs := startFakeServer(t, func(i int32, nc net.Conn, br *bufio.Reader, bw *bufio.Writer) {
			if i == 0 {
				defer func() { _ = nc.Close() }()
				_, streamID, metaLen, _, err := proto.ReadHeader(br)
				if err != nil {
					return
				}
				_, _ = io.CopyN(io.Discard, br, int64(metaLen))
				respMeta, _ := proto.EncodeObjectInfo("application/octet-stream", bodyLen, "e", "s", time.Now().UTC().Format(time.RFC3339), nil)
				_ = proto.WriteHeader(bw, proto.StatusOK, streamID, uint32(len(respMeta)), bodyLen)
				_, _ = bw.Write(respMeta)
				// Only write 64 bytes; if Close() tried to drain bodyLen it would block/hang.
				_, _ = bw.Write(bytes.Repeat([]byte("Z"), 64))
				_ = bw.Flush()
				time.Sleep(5 * time.Second)
				return
			}
			serveRequests(nc, br, bw)
		})

		c, err := Dial(context.Background(), fs.addr(), "tok", "sec", WithPoolSize(1))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()

		res, err := c.GetObject(context.Background(), "bkt", "huge")
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 16)
		if _, err := io.ReadFull(res.Body, buf); err != nil {
			t.Fatal(err)
		}

		start := time.Now()
		if err := res.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("Close on oversized unread tail blocked for %v", elapsed)
		}
		if len(c.pool) != 0 {
			t.Fatalf("expected connection with oversized unread tail to be dropped, pool len=%d", len(c.pool))
		}
		if err := c.Ping(context.Background()); err != nil {
			t.Fatalf("Ping after dropped oversized conn: %v", err)
		}
		if accepts := fs.accepts.Load(); accepts != 2 {
			t.Fatalf("expected 2 connections, got %d", accepts)
		}
	})

	t.Run("cancelled ctx drops connection instead of draining", func(t *testing.T) {
		fs := startFakeServer(t, func(i int32, nc net.Conn, br *bufio.Reader, bw *bufio.Writer) {
			if i == 0 {
				defer func() { _ = nc.Close() }()
				_, streamID, metaLen, _, err := proto.ReadHeader(br)
				if err != nil {
					return
				}
				_, _ = io.CopyN(io.Discard, br, int64(metaLen))
				respMeta, _ := proto.EncodeObjectInfo("application/octet-stream", 4096, "e", "s", time.Now().UTC().Format(time.RFC3339), nil)
				_ = proto.WriteHeader(bw, proto.StatusOK, streamID, uint32(len(respMeta)), 4096)
				_, _ = bw.Write(respMeta)
				_, _ = bw.Write([]byte("head"))
				_ = bw.Flush()
				time.Sleep(5 * time.Second)
				return
			}
			serveRequests(nc, br, bw)
		})

		c, err := Dial(context.Background(), fs.addr(), "tok", "sec", WithPoolSize(1))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()

		ctx, cancel := context.WithCancel(context.Background())
		res, err := c.GetObject(ctx, "bkt", "obj")
		if err != nil {
			t.Fatal(err)
		}
		cancel()

		start := time.Now()
		_ = res.Body.Close()
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("Close after ctx cancel blocked for %v", elapsed)
		}
		if len(c.pool) != 0 {
			t.Fatalf("expected cancelled conn to be dropped, pool len=%d", len(c.pool))
		}
	})
}

func TestSendAndReadMeta_NoRetryOnNetworkTimeout(t *testing.T) {
	fs := startFakeServer(t, func(_ int32, nc net.Conn, br *bufio.Reader, _ *bufio.Writer) {
		defer func() { _ = nc.Close() }()
		_, _, metaLen, _, err := proto.ReadHeader(br)
		if err != nil {
			return
		}
		_, _ = io.CopyN(io.Discard, br, int64(metaLen))
		// Hold the socket open longer than client's MinOperation so socket ReadHeader
		// returns net.Error.Timeout() while ctx.Err() is still nil.
		time.Sleep(500 * time.Millisecond)
	})

	c, err := Dial(context.Background(), fs.addr(), "tok", "sec",
		WithPoolSize(1),
		WithTimeouts(Timeouts{
			Dial:         2 * time.Second,
			MinOperation: 80 * time.Millisecond,
			Slack:        10 * time.Millisecond,
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	err = c.Ping(context.Background())
	if err == nil {
		t.Fatal("expected timeout error from Ping")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %v", err)
	}
	if accepts := fs.accepts.Load(); accepts != 1 {
		t.Fatalf("expected exactly 1 connection (no retry on timeout), got %d", accepts)
	}
}

func TestWatchCancel_NoGoroutineLeak(t *testing.T) {
	fs := startFakeServer(t, func(_ int32, nc net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		serveRequests(nc, br, bw)
	})

	c, err := Dial(context.Background(), fs.addr(), "tok", "sec", WithPoolSize(2))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	// Warm up pool before measuring goroutines.
	if err := c.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	base := runtime.NumGoroutine()

	for range 100 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := c.Ping(ctx); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > base+5 {
		t.Fatalf("goroutine count grew from %d to %d after 100 cancellable requests", base, after)
	}
}
