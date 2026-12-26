package client

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ivangsm/jay/proto"
)

func TestMutationLostResponseDoesNotReplay(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(map[bool]string{false: "header", true: "metadata"}[partial], func(t *testing.T) {
			var value atomic.Int32
			value.Store(1)
			fs := startFakeServer(t, func(_ int32, nc net.Conn, br *bufio.Reader, bw *bufio.Writer) {
				defer nc.Close()
				op, stream, ml, dl, err := proto.ReadHeader(br)
				if err != nil {
					return
				}
				if _, err = io.CopyN(io.Discard, br, int64(ml)+dl); err != nil {
					return
				}
				if op != proto.OpDeleteObject {
					return
				}
				value.Store(0) // The first delete commits.
				value.Store(2) // Another client recreates the object before reply loss.
				if partial {
					_ = proto.WriteHeader(bw, proto.StatusOK, stream, 4, 0)
					_, _ = bw.Write([]byte{1})
					_ = bw.Flush()
				}
			})
			c, err := Dial(context.Background(), fs.addr(), "tok", "sec")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = c.DeleteObject(context.Background(), "bucket", "key")
			lostReply := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
			if !errors.Is(err, ErrIndeterminate) || !lostReply {
				t.Fatalf("expected indeterminate EOF, got %v", err)
			}
			if value.Load() != 2 {
				t.Fatal("recreated object was deleted")
			}
			if fs.accepts.Load() != 1 {
				t.Fatalf("mutation was replayed on %d connections", fs.accepts.Load())
			}
		})
	}
}

type loseReplyReader struct {
	r          io.Reader
	afterReply func() error
}

func (r *loseReplyReader) Read(p []byte) (int, error) {
	_, err := r.r.Read(p)
	if err != nil {
		return 0, err
	}
	if err := r.afterReply(); err != nil {
		return 0, err
	}
	return 0, io.EOF
}

func TestDeleteLostReplyPreservesRecreatedObject(t *testing.T) {
	env := setup(t)
	ctx := context.Background()
	other, err := Dial(ctx, env.addr, env.tokenID, env.secret)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := env.client.CreateBucket(ctx, "lost-reply"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.client.PutObject(ctx, "lost-reply", "key", strings.NewReader("A"), 1, nil); err != nil {
		t.Fatal(err)
	}
	cn := <-env.client.pool
	cn.br = bufio.NewReader(&loseReplyReader{r: cn.nc, afterReply: func() error {
		_, err := other.PutObject(ctx, "lost-reply", "key", strings.NewReader("BB"), 2, nil)
		return err
	}})
	env.client.pool <- cn
	err = env.client.DeleteObject(ctx, "lost-reply", "key")
	if !errors.Is(err, ErrIndeterminate) || !errors.Is(err, io.EOF) {
		t.Fatalf("expected indeterminate EOF, got %v", err)
	}
	got, err := other.GetObject(ctx, "lost-reply", "key")
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	body, err := io.ReadAll(got.Body)
	if err != nil || string(body) != "BB" {
		t.Fatalf("recreated object = %q, %v", body, err)
	}
}
