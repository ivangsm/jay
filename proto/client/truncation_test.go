package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ivangsm/jay/proto"
)

type slowCancelReader struct {
	chunk    []byte
	sentOnce bool
	firstOut chan struct{}
	ctx      context.Context
}

func (r *slowCancelReader) Read(p []byte) (int, error) {
	if !r.sentOnce {
		r.sentOnce = true
		n := copy(p, r.chunk)
		close(r.firstOut)
		return n, nil
	}
	<-r.ctx.Done()
	return 0, r.ctx.Err()
}

func TestPutObject_CancelMidSlowStreamPreservesOriginal(t *testing.T) {
	env := setup(t)
	ctx := context.Background()

	if _, err := env.client.CreateBucket(ctx, "bkt"); err != nil {
		t.Fatal(err)
	}
	orig := []byte("original-data")
	origSum := sha256.Sum256(orig)
	origSHA := hex.EncodeToString(origSum[:])

	putRes, err := env.client.PutObject(ctx, "bkt", "key.bin", bytes.NewReader(orig), int64(len(orig)), nil)
	if err != nil {
		t.Fatalf("initial PutObject: %v", err)
	}

	putCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	firstOut := make(chan struct{})
	slow := &slowCancelReader{
		chunk:    bytes.Repeat([]byte("A"), 1024),
		firstOut: firstOut,
		ctx:      putCtx,
	}

	go func() {
		<-firstOut
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	_, err = env.client.PutObject(putCtx, "bkt", "key.bin", slow, 100000, nil)
	if err == nil {
		t.Fatal("expected PutObject error after context cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	info, err := env.client.HeadObject(ctx, "bkt", "key.bin")
	if err != nil {
		t.Fatalf("HeadObject after cancelled put: %v", err)
	}
	if info.Size != int64(len(orig)) || info.ChecksumSHA256 != origSHA || info.ETag != putRes.ETag {
		t.Fatalf("object metadata mutated: %+v", info)
	}

	res, err := env.client.GetObject(ctx, "bkt", "key.bin")
	if err != nil {
		t.Fatalf("GetObject after cancelled put: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	got, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("object body = %q, want %q", got, orig)
	}
}

func TestGetObject_TruncatedResponseReturnsUnexpectedEOFAndDropsConn(t *testing.T) {
	fs := startFakeServer(t, func(i int32, nc net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		if i == 0 {
			defer func() { _ = nc.Close() }()
			_, streamID, metaLen, dataLen, err := proto.ReadHeader(br)
			if err != nil {
				return
			}
			if metaLen > 0 {
				if _, err := io.CopyN(io.Discard, br, int64(metaLen)); err != nil {
					return
				}
			}
			if dataLen > 0 {
				if _, err := io.CopyN(io.Discard, br, dataLen); err != nil {
					return
				}
			}
			respMeta, err := proto.EncodeObjectInfo(
				"application/octet-stream",
				100000,
				"etag",
				"sha",
				time.Now().UTC().Format(time.RFC3339),
				nil,
			)
			if err != nil {
				return
			}
			if err := proto.WriteHeader(bw, proto.StatusOK, streamID, uint32(len(respMeta)), 100000); err != nil {
				return
			}
			if _, err := bw.Write(respMeta); err != nil {
				return
			}
			if _, err := bw.Write(bytes.Repeat([]byte("B"), 1000)); err != nil {
				return
			}
			_ = bw.Flush()
			return
		}
		serveRequests(nc, br, bw)
	})

	c, err := Dial(context.Background(), fs.addr(), "tok", "sec", WithPoolSize(1))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = c.Close() }()

	res, err := c.GetObject(context.Background(), "bkt", "obj")
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}

	got, readErr := io.ReadAll(res.Body)
	if !errors.Is(readErr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF, got %v (read %d bytes)", readErr, len(got))
	}
	if len(got) != 1000 {
		t.Fatalf("read %d bytes before EOF, want 1000", len(got))
	}

	if err := res.Body.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if pooled := len(c.pool); pooled != 0 {
		t.Fatalf("expected broken connection to be dropped from pool, pool len = %d", pooled)
	}

	// Next operation must open a fresh connection rather than reusing the broken one.
	if err := c.Ping(context.Background()); err != nil {
		t.Fatalf("Ping after truncated GetObject: %v", err)
	}
	if accepts := fs.accepts.Load(); accepts != 2 {
		t.Fatalf("expected 2 connections (broken conn dropped, fresh conn dialed), got %d", accepts)
	}
}
