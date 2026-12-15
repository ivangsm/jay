package proto

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ivangsm/jay/auth"
	"github.com/ivangsm/jay/internal/ratelimit"
	"github.com/ivangsm/jay/meta"
)

func TestMetaReadDeadline_PreventsSlowloris(t *testing.T) {
	client, server := tcpPair(t)
	h := &connHandler{
		log:             discardLogger(),
		token:           &meta.Token{TokenID: "tok", AccountID: "acc", AllowedActions: meta.AllActions, Status: "active"},
		conn:            server,
		br:              bufio.NewReaderSize(server, 64*1024),
		bw:              bufio.NewWriterSize(server, 64*1024),
		limiter:         ratelimit.New(ratelimit.Config{}),
		limitKey:        "tok",
		metaReadTimeout: 80 * time.Millisecond,
	}

	// Send valid header declaring 100 bytes of metadata, then only 1 byte and stall.
	go func() {
		_ = WriteHeader(client, OpHeadBucket, 1, 100, 0)
		_, _ = client.Write([]byte{0x01})
	}()

	start := time.Now()
	err := h.handleOneRequest()
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout reading stalled metadata payload")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("meta read timeout took %v, expected ~80ms", elapsed)
	}
}

func TestProgressDeadlineReader_ExtendsOnProgressAndTimesOutOnStall(t *testing.T) {
	t.Run("active transfer past initial step completes", func(t *testing.T) {
		client, server := tcpPair(t)
		const step = 80 * time.Millisecond

		pdr, err := newProgressDeadlineReader(bufio.NewReader(server), server, step)
		if err != nil {
			t.Fatal(err)
		}

		// Send 6 chunks spaced 30ms apart (180ms total > 80ms step).
		chunk := bytes.Repeat([]byte("A"), 64)
		go func() {
			for range 6 {
				time.Sleep(30 * time.Millisecond)
				if _, werr := client.Write(chunk); werr != nil {
					return
				}
			}
			_ = client.Close()
		}()

		got, err := io.ReadAll(pdr)
		if err != nil {
			t.Fatalf("active slow stream failed: %v", err)
		}
		if len(got) != 6*len(chunk) {
			t.Fatalf("read %d bytes, want %d", len(got), 6*len(chunk))
		}
	})

	t.Run("stalled transfer times out within step", func(t *testing.T) {
		client, server := tcpPair(t)
		const step = 80 * time.Millisecond

		pdr, err := newProgressDeadlineReader(bufio.NewReader(server), server, step)
		if err != nil {
			t.Fatal(err)
		}

		go func() {
			_, _ = client.Write([]byte("one-chunk"))
			// Keep socket open without sending more bytes.
			time.Sleep(500 * time.Millisecond)
		}()

		start := time.Now()
		_, err = io.ReadAll(pdr)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected timeout on stalled stream")
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected net.Error timeout, got %v", err)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("stalled read took %v, expected ~80ms", elapsed)
		}
	})
}

func TestShutdownConcurrentWithAccept_NoRace(t *testing.T) {
	for range 10 {
		s := NewServer(nil, nil, auth.New(nil), discardLogger(), nil, 0, 0)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		shutdown, err := s.ListenAndServe(addr)
		if err != nil {
			t.Fatal(err)
		}

		var dialWG sync.WaitGroup
		for range 4 {
			dialWG.Go(func() {
				c, derr := net.DialTimeout("tcp", addr, 200*time.Millisecond)
				if derr == nil {
					_ = c.Close()
				}
			})
		}

		if err := shutdown(); err != nil {
			t.Fatalf("shutdown: %v", err)
		}
		dialWG.Wait()
	}
}
