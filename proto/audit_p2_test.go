package proto_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ivangsm/jay/auth"
	"github.com/ivangsm/jay/maintenance"
	"github.com/ivangsm/jay/meta"
	"github.com/ivangsm/jay/proto"
	"github.com/ivangsm/jay/proto/client"
	"github.com/ivangsm/jay/store"
)

func setupWithMetrics(t *testing.T) (*testEnv, *maintenance.Metrics) {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.NewJSONHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))

	db, err := meta.Open(filepath.Join(dir, "meta", "jay.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetSigningSecret("test-secret")
	t.Cleanup(func() { _ = db.Close() })

	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}

	au := auth.New(db)
	account := &meta.Account{AccountID: "test-account", Name: "test", Status: "active"}
	if err := db.CreateAccount(account); err != nil {
		t.Fatal(err)
	}

	secretBytes := make([]byte, 32)
	_, _ = rand.Read(secretBytes)
	secret := hex.EncodeToString(secretBytes)
	hash, _ := auth.HashSecret(secret)

	token := &meta.Token{
		TokenID:        "test-token",
		AccountID:      "test-account",
		Name:           "test",
		SecretHash:     hash,
		AllowedActions: meta.AllActions,
		Status:         "active",
	}
	if err := db.CreateToken(token); err != nil {
		t.Fatal(err)
	}

	metrics := maintenance.NewMetrics()
	srv := proto.NewServer(db, st, au, log, metrics, 0, 0)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	shutdown, err := srv.ListenAndServe(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = shutdown() })

	return &testEnv{
		db:       db,
		store:    st,
		server:   srv,
		dir:      dir,
		addr:     addr,
		tokenID:  "test-token",
		secret:   secret,
		shutdown: shutdown,
	}, metrics
}

func TestGetObjectAndRange_RetryOnENOENT_MissingFileUnavailable(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "enoent-bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PutObject(ctx, "enoent-bkt", "gone.txt", strings.NewReader("hello-world"), 11, nil); err != nil {
		t.Fatal(err)
	}

	bkt, err := env.db.GetBucket("enoent-bkt")
	if err != nil {
		t.Fatal(err)
	}
	obj, err := env.db.GetObjectMeta(bkt.ID, "gone.txt")
	if err != nil {
		t.Fatal(err)
	}
	absPath, err := env.store.SafePath(obj.LocationRef)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(absPath); err != nil {
		t.Fatal(err)
	}

	_, err = c.GetObject(ctx, "enoent-bkt", "gone.txt")
	requireClientErrorCode(t, err, "ObjectUnavailable")

	_, err = c.GetObjectRange(ctx, "enoent-bkt", "gone.txt", 0, 5)
	requireClientErrorCode(t, err, "ObjectUnavailable")

	if err := c.Ping(ctx); err != nil {
		t.Fatalf("connection broken after ENOENT GetObject/GetObjectRange: %v", err)
	}
}

func TestGetObjectAndRange_ConcurrentOverwriteNoInternalError(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "race-bkt"); err != nil {
		t.Fatal(err)
	}
	vA := strings.Repeat("A", 128)
	vB := strings.Repeat("B", 256)
	if _, err := c.PutObject(ctx, "race-bkt", "hot.bin", strings.NewReader(vA), int64(len(vA)), nil); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 64)

	wg.Go(func() {
		wc := dial(t, env)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			payload := vA
			if i%2 == 1 {
				payload = vB
			}
			if _, err := wc.PutObject(ctx, "race-bkt", "hot.bin", strings.NewReader(payload), int64(len(payload)), nil); err != nil {
				errs <- fmt.Errorf("put %d: %w", i, err)
				return
			}
		}
	})

	for r := range 3 {
		wg.Go(func() {
			rc := dial(t, env)
			for i := range 60 {
				var res *client.GetResult
				var err error
				if (i+r)%2 == 0 {
					res, err = rc.GetObject(ctx, "race-bkt", "hot.bin")
				} else {
					res, err = rc.GetObjectRange(ctx, "race-bkt", "hot.bin", 0, 64)
				}
				if err != nil {
					errs <- fmt.Errorf("read %d: %w", i, err)
					return
				}
				body, rerr := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if rerr != nil {
					errs <- fmt.Errorf("read body %d: %w", i, rerr)
					return
				}
				s := string(body)
				if s != vA && s != vB && s != vA[:64] && s != vB[:64] {
					errs <- fmt.Errorf("corrupt read len=%d", len(s))
					return
				}
			}
		})
	}

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestListObjects_AutoTruncatesUnderMaxMetaSize(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "big-list"); err != nil {
		t.Fatal(err)
	}
	bkt, err := env.db.GetBucket("big-list")
	if err != nil {
		t.Fatal(err)
	}

	// 25 objects * ~50 KiB ContentType each ≈ 1.25 MiB > proto.MaxMetaSize (1 MiB),
	// forcing handleListObjects to auto-truncate across multiple pages.
	const total = 25
	bigCT := strings.Repeat("t", 50000)
	want := make(map[string]bool, total)
	for i := range total {
		key := fmt.Sprintf("item-%04d", i)
		want[key] = true
		if _, err := env.db.PutObjectMeta(&meta.Object{
			BucketID:       bkt.ID,
			Key:            key,
			ObjectID:       fmt.Sprintf("obj-%04d", i),
			State:          "active",
			SizeBytes:      1,
			ContentType:    bigCT,
			ETag:           "etag",
			ChecksumSHA256: "sha",
			LocationRef:    "unused",
			CreatedAt:      time.Now().UTC(),
			UpdatedAt:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("PutObjectMeta %d: %v", i, err)
		}
	}

	got := make(map[string]bool, total)
	var cursor string
	pages := 0
	for {
		pages++
		res, err := c.ListObjects(ctx, "big-list", &client.ListOptions{
			MaxKeys:    10000,
			StartAfter: cursor,
		})
		if err != nil {
			t.Fatalf("page %d ListObjects: %v", pages, err)
		}
		if pages == 1 {
			if !res.IsTruncated {
				t.Fatal("expected first page to be auto-truncated under MaxMetaSize")
			}
			if len(res.Objects) == 0 || len(res.Objects) >= total {
				t.Fatalf("unexpected first page count: %d", len(res.Objects))
			}
			if res.NextStartAfter != res.Objects[len(res.Objects)-1].Key {
				t.Fatalf("NextStartAfter = %q, want %q", res.NextStartAfter, res.Objects[len(res.Objects)-1].Key)
			}
		}
		for _, o := range res.Objects {
			if got[o.Key] {
				t.Fatalf("duplicate key %q on page %d", o.Key, pages)
			}
			got[o.Key] = true
		}
		if !res.IsTruncated {
			break
		}
		if res.NextStartAfter == "" || res.NextStartAfter == cursor {
			t.Fatalf("page %d did not advance cursor: %q", pages, res.NextStartAfter)
		}
		cursor = res.NextStartAfter
	}

	if pages < 2 {
		t.Fatalf("expected at least 2 pages, got %d", pages)
	}
	if len(got) != len(want) {
		t.Fatalf("collected %d unique objects, want %d", len(got), len(want))
	}
	for k := range want {
		if !got[k] {
			t.Fatalf("missing key %q", k)
		}
	}
}

func TestListParts_ExceedingMaxMetaSizeReturnsInvalidArgument(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "lp-big"); err != nil {
		t.Fatal(err)
	}
	uploadID, err := c.CreateMultipartUpload(ctx, "lp-big", "huge.bin", nil)
	if err != nil {
		t.Fatal(err)
	}

	// 20 parts * ~60 KiB metadata each ≈ 1.2 MiB > proto.MaxMetaSize (1 MiB).
	const numParts = 20
	etag := strings.Repeat("a", 30000)
	sha := strings.Repeat("b", 30000)
	for pn := 1; pn <= numParts; pn++ {
		if err := env.db.AddMultipartPart(uploadID, meta.MultipartPart{
			PartNumber:     pn,
			Size:           1024,
			ETag:           etag,
			ChecksumSHA256: sha,
			LocationRef:    "unused",
			CreatedAt:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("AddMultipartPart %d: %v", pn, err)
		}
	}

	_, err = c.ListParts(ctx, "lp-big", "huge.bin", uploadID)
	requireClientErrorCode(t, err, "InvalidArgument")

	// Framing on the connection must remain intact.
	if err := c.Ping(ctx); err != nil {
		t.Fatalf("Ping after oversized ListParts: %v", err)
	}
}

func TestCompleteMultipartUpload_ETagVerificationAndBackwardCompat(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "mp-etag"); err != nil {
		t.Fatal(err)
	}

	t.Run("mismatch rejected with InvalidPart then succeeds with matching quoted uppercase ETag", func(t *testing.T) {
		uploadID, err := c.CreateMultipartUpload(ctx, "mp-etag", "verified.bin", nil)
		if err != nil {
			t.Fatal(err)
		}
		e1, err := c.UploadPart(ctx, "mp-etag", "verified.bin", uploadID, 1, strings.NewReader("part-one-"), 9)
		if err != nil {
			t.Fatal(err)
		}
		e2, err := c.UploadPart(ctx, "mp-etag", "verified.bin", uploadID, 2, strings.NewReader("part-two"), 8)
		if err != nil {
			t.Fatal(err)
		}

		// Wrong ETag for part 2 must fail with InvalidPart and keep upload retryable.
		_, err = c.CompleteMultipartUpload(ctx, "mp-etag", "verified.bin", uploadID, []client.CompletePart{
			{PartNumber: 1, ETag: e1},
			{PartNumber: 2, ETag: strings.Repeat("0", 32)},
		})
		requireClientErrorCode(t, err, "InvalidPart")

		// Retry with matching ETags (including S3-style quoted uppercase ETag).
		if _, err := c.CompleteMultipartUpload(ctx, "mp-etag", "verified.bin", uploadID, []client.CompletePart{
			{PartNumber: 1, ETag: `"` + strings.ToUpper(e1) + `"`},
			{PartNumber: 2, ETag: e2},
		}); err != nil {
			t.Fatalf("CompleteMultipartUpload retry: %v", err)
		}

		res, err := c.GetObject(ctx, "mp-etag", "verified.bin")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		got, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "part-one-part-two" {
			t.Fatalf("got %q, want %q", got, "part-one-part-two")
		}
	})

	t.Run("legacy complete without ETags remains compatible", func(t *testing.T) {
		uploadID, err := c.CreateMultipartUpload(ctx, "mp-etag", "legacy.bin", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.UploadPart(ctx, "mp-etag", "legacy.bin", uploadID, 1, strings.NewReader("legacy-body"), 11); err != nil {
			t.Fatal(err)
		}
		if _, err := c.CompleteMultipartUpload(ctx, "mp-etag", "legacy.bin", uploadID, []client.CompletePart{
			{PartNumber: 1},
		}); err != nil {
			t.Fatalf("legacy CompleteMultipartUpload without ETag: %v", err)
		}
	})
}

func TestMetrics_BucketMultipartHeadAndDownload(t *testing.T) {
	env, metrics := setupWithMetrics(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "metrics-bkt"); err != nil {
		t.Fatal(err)
	}
	if got := metrics.CreateBucketTotal.Load(); got != 1 {
		t.Fatalf("CreateBucketTotal = %d, want 1", got)
	}

	// Head on missing key must NOT increment HeadObjectTotal.
	if _, err := c.HeadObject(ctx, "metrics-bkt", "missing.txt"); err == nil {
		t.Fatal("expected error for missing key")
	}
	if got := metrics.HeadObjectTotal.Load(); got != 0 {
		t.Fatalf("HeadObjectTotal after missing object = %d, want 0", got)
	}

	payload := "0123456789abcdef" // 16 bytes
	if _, err := c.PutObject(ctx, "metrics-bkt", "obj.txt", strings.NewReader(payload), int64(len(payload)), nil); err != nil {
		t.Fatal(err)
	}
	if got := metrics.PutObjectTotal.Load(); got != 1 {
		t.Fatalf("PutObjectTotal = %d, want 1", got)
	}
	if got := metrics.BytesUploaded.Load(); got != 16 {
		t.Fatalf("BytesUploaded = %d, want 16", got)
	}

	if _, err := c.HeadObject(ctx, "metrics-bkt", "obj.txt"); err != nil {
		t.Fatal(err)
	}
	if got := metrics.HeadObjectTotal.Load(); got != 1 {
		t.Fatalf("HeadObjectTotal = %d, want 1", got)
	}

	// Full GET (16 bytes) + Range GET (5 bytes) => BytesDownloaded = 21.
	res, err := c.GetObject(ctx, "metrics-bkt", "obj.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(res.Body)
	_ = res.Body.Close()

	resRange, err := c.GetObjectRange(ctx, "metrics-bkt", "obj.txt", 2, 5)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resRange.Body)
	_ = resRange.Body.Close()

	if got := metrics.GetObjectTotal.Load(); got != 2 {
		t.Fatalf("GetObjectTotal = %d, want 2", got)
	}
	if got := metrics.BytesDownloaded.Load(); got != 21 {
		t.Fatalf("BytesDownloaded = %d, want 21", got)
	}

	// Truncate stored file to 4 bytes while metadata says 16: BytesDownloaded must
	// reflect the 4 bytes actually transferred, not 16.
	bkt, err := env.db.GetBucket("metrics-bkt")
	if err != nil {
		t.Fatal(err)
	}
	obj, err := env.db.GetObjectMeta(bkt.ID, "obj.txt")
	if err != nil {
		t.Fatal(err)
	}
	absPath, err := env.store.SafePath(obj.LocationRef)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(absPath, 4); err != nil {
		t.Fatal(err)
	}
	truncRes, err := c.GetObject(ctx, "metrics-bkt", "obj.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := io.ReadAll(truncRes.Body)
	_ = truncRes.Body.Close()
	if !errors.Is(readErr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrUnexpectedEOF on truncated file, got %v", readErr)
	}
	// Wait briefly until server finishes updating BytesDownloaded after stream error.
	deadline := time.Now().Add(time.Second)
	for metrics.BytesDownloaded.Load() != 25 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := metrics.BytesDownloaded.Load(); got != 25 {
		t.Fatalf("BytesDownloaded after 4-byte truncated read = %d, want 25", got)
	}

	// Multipart complete increments PutObjectTotal and BytesUploaded.
	upID, err := c.CreateMultipartUpload(ctx, "metrics-bkt", "mp.bin", nil)
	if err != nil {
		t.Fatal(err)
	}
	pe1, err := c.UploadPart(ctx, "metrics-bkt", "mp.bin", upID, 1, strings.NewReader("12345"), 5)
	if err != nil {
		t.Fatal(err)
	}
	pe2, err := c.UploadPart(ctx, "metrics-bkt", "mp.bin", upID, 2, strings.NewReader("6789012345"), 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.CompleteMultipartUpload(ctx, "metrics-bkt", "mp.bin", upID, []client.CompletePart{
		{PartNumber: 1, ETag: pe1},
		{PartNumber: 2, ETag: pe2},
	}); err != nil {
		t.Fatal(err)
	}
	if got := metrics.PutObjectTotal.Load(); got != 2 {
		t.Fatalf("PutObjectTotal after multipart = %d, want 2", got)
	}
	if got := metrics.BytesUploaded.Load(); got != 31 {
		t.Fatalf("BytesUploaded after multipart = %d, want 31", got)
	}

	// Delete objects and bucket -> DeleteBucketTotal == 1.
	if err := c.DeleteObject(ctx, "metrics-bkt", "obj.txt"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteObject(ctx, "metrics-bkt", "mp.bin"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteBucket(ctx, "metrics-bkt"); err != nil {
		t.Fatal(err)
	}
	if got := metrics.DeleteBucketTotal.Load(); got != 1 {
		t.Fatalf("DeleteBucketTotal = %d, want 1", got)
	}
}
