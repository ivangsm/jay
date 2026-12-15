package objops_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"uuid"

	"github.com/ivangsm/jay/auth"
	"github.com/ivangsm/jay/internal/objops"
	"github.com/ivangsm/jay/meta"
	"github.com/ivangsm/jay/store"
)

// setupTestService spins up an in-memory-backed meta.DB and a temp-dir store,
// creates one account + one token with full actions, and returns the wired-up
// objops.Service along with the handles needed to arrange + assert state.
func setupTestService(t *testing.T) (*objops.Service, *meta.DB, *meta.Token, *meta.Bucket) {
	t.Helper()
	dir := t.TempDir()

	db, err := meta.Open(filepath.Join(dir, "jay.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	db.SetSigningSecret("test-signing-secret-at-least-32-chars-long!")
	t.Cleanup(func() { _ = db.Close() })

	st, err := store.New(dir)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	acc := &meta.Account{AccountID: uuid.New().String(), Name: "test", Status: "active"}
	if err := db.CreateAccount(acc); err != nil {
		t.Fatal(err)
	}

	tok := &meta.Token{
		TokenID:        "tok-1",
		AccountID:      acc.AccountID,
		Name:           "t",
		SecretHash:     "ignored",
		AllowedActions: meta.AllActions,
		Status:         "active",
	}
	if err := db.CreateToken(tok); err != nil {
		t.Fatal(err)
	}

	bkt := &meta.Bucket{
		ID:             uuid.New().String(),
		Name:           "bkt",
		OwnerAccountID: acc.AccountID,
		Visibility:     "private",
		Status:         "active",
	}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return objops.New(db, st, log), db, tok, bkt
}

func TestPutGetHeadDelete_RoundTrip(t *testing.T) {
	svc, _, tok, _ := setupTestService(t)
	ctx := context.Background()
	id := objops.Identity{TokenID: tok.TokenID, AccountID: tok.AccountID, SourceIP: "10.0.0.1"}

	// PUT
	putID := id
	putID.Action = meta.ActionObjectPut
	_, err := svc.PutObject(ctx, tok, "bkt", "hello.txt", "text/plain",
		bytes.NewReader([]byte("hello world")), objops.PutOptions{}, putID)
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	// HEAD
	headID := id
	headID.Action = meta.ActionObjectGet
	obj, err := svc.HeadObject(ctx, tok, "bkt", "hello.txt", headID)
	if err != nil {
		t.Fatalf("head: %v", err)
	}
	if obj.SizeBytes != 11 {
		t.Fatalf("want size 11, got %d", obj.SizeBytes)
	}

	// GET (body stream)
	var buf bytes.Buffer
	getID := id
	getID.Action = meta.ActionObjectGet
	obj, err = svc.GetObject(ctx, tok, "bkt", "hello.txt", &buf, getID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if buf.String() != "hello world" {
		t.Fatalf("body mismatch: %q", buf.String())
	}
	if obj.ChecksumSHA256 == "" {
		t.Fatal("missing checksum")
	}

	// DELETE
	delID := id
	delID.Action = meta.ActionObjectDelete
	if err := svc.DeleteObject(ctx, tok, "bkt", "hello.txt", delID); err != nil {
		t.Fatalf("delete: %v", err)
	}

	// GET after delete → ErrObjectNotFound
	_, err = svc.HeadObject(ctx, tok, "bkt", "hello.txt", headID)
	if !errors.Is(err, objops.ErrObjectNotFound) {
		t.Fatalf("want ErrObjectNotFound, got %v", err)
	}

	// DELETE idempotent
	if err := svc.DeleteObject(ctx, tok, "bkt", "gone.txt", delID); err != nil {
		t.Fatalf("delete-noop: %v", err)
	}
}

func TestBucketPolicyDeny_BlocksGet(t *testing.T) {
	svc, db, tok, bkt := setupTestService(t)
	ctx := context.Background()

	// Attach a policy that denies GET for this token on prefix "secret/".
	policy := auth.BucketPolicy{
		Version: "1",
		Statements: []auth.PolicyStatement{{
			Effect:   "deny",
			Actions:  []string{meta.ActionObjectGet},
			Prefixes: []string{"secret/"},
			Subjects: []string{tok.TokenID},
		}},
	}
	raw, _ := json.Marshal(policy)
	if err := db.UpdateBucketPolicy(bkt.Name, raw); err != nil {
		t.Fatalf("attach policy: %v", err)
	}

	// PUT is allowed (policy only blocks GET).
	putID := objops.Identity{TokenID: tok.TokenID, AccountID: tok.AccountID, Action: meta.ActionObjectPut}
	if _, err := svc.PutObject(ctx, tok, "bkt", "secret/data.bin", "application/octet-stream",
		bytes.NewReader([]byte("classified")), objops.PutOptions{}, putID); err != nil {
		t.Fatalf("put: %v", err)
	}

	// GET must be denied by policy.
	getID := objops.Identity{TokenID: tok.TokenID, AccountID: tok.AccountID, Action: meta.ActionObjectGet}
	_, err := svc.GetObject(ctx, tok, "bkt", "secret/data.bin", io.Discard, getID)
	if !errors.Is(err, objops.ErrPolicyDenied) {
		t.Fatalf("want ErrPolicyDenied, got %v", err)
	}

	// GET on a non-matching prefix is still allowed.
	if _, err := svc.PutObject(ctx, tok, "bkt", "public/ok.bin", "application/octet-stream",
		bytes.NewReader([]byte("ok")), objops.PutOptions{}, putID); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := svc.GetObject(ctx, tok, "bkt", "public/ok.bin", &buf, getID); err != nil {
		t.Fatalf("allowed get: %v", err)
	}
	if buf.String() != "ok" {
		t.Fatalf("body mismatch: %q", buf.String())
	}
}

func TestBucketNotFound(t *testing.T) {
	svc, _, tok, _ := setupTestService(t)
	ctx := context.Background()
	id := objops.Identity{TokenID: tok.TokenID, Action: meta.ActionObjectGet}
	_, err := svc.HeadObject(ctx, tok, "no-such-bucket", "x", id)
	if !errors.Is(err, objops.ErrBucketNotFound) {
		t.Fatalf("want ErrBucketNotFound, got %v", err)
	}
}

func TestTokenMissingAction_Denied(t *testing.T) {
	svc, db, _, _ := setupTestService(t)
	ctx := context.Background()

	// A token that is explicitly NOT allowed to PUT.
	readTok := &meta.Token{
		TokenID:        "read-only",
		AccountID:      "acct-x",
		Name:           "ro",
		SecretHash:     "ignored",
		AllowedActions: []string{meta.ActionObjectGet},
		Status:         "active",
	}
	// Seed the token's account too — otherwise auth wouldn't care, but objops
	// doesn't re-check Account status (that's auth.validateToken's job). We
	// only need the token record present so objops.authorize runs its scope
	// checks.
	_ = db.CreateAccount(&meta.Account{AccountID: "acct-x", Name: "x", Status: "active"})
	if err := db.CreateToken(readTok); err != nil {
		t.Fatal(err)
	}

	id := objops.Identity{TokenID: readTok.TokenID, AccountID: readTok.AccountID, Action: meta.ActionObjectPut}
	_, err := svc.PutObject(ctx, readTok, "bkt", "x", "text/plain",
		bytes.NewReader([]byte("x")), objops.PutOptions{}, id)
	if !errors.Is(err, objops.ErrAccessDenied) {
		t.Fatalf("want ErrAccessDenied, got %v", err)
	}
}

func TestPutObject_MaxObjectSize(t *testing.T) {
	svc, db, tok, bkt := setupTestService(t)
	ctx := context.Background()
	svc.SetMaxObjectSize(8)

	if got := svc.MaxObjectSize(); got != 8 {
		t.Fatalf("MaxObjectSize: want 8, got %d", got)
	}

	putID := objops.Identity{TokenID: tok.TokenID, AccountID: tok.AccountID, Action: meta.ActionObjectPut}

	// Exactly at the limit is accepted.
	if _, err := svc.PutObject(ctx, tok, "bkt", "ok.bin", "application/octet-stream",
		bytes.NewReader([]byte("12345678")), objops.PutOptions{}, putID); err != nil {
		t.Fatalf("put at limit: %v", err)
	}

	// One byte over the limit is rejected and leaves no metadata behind.
	_, err := svc.PutObject(ctx, tok, "bkt", "too-big.bin", "application/octet-stream",
		bytes.NewReader([]byte("123456789")), objops.PutOptions{}, putID)
	if !errors.Is(err, objops.ErrObjectTooLarge) {
		t.Fatalf("want ErrObjectTooLarge, got %v", err)
	}
	if _, err := db.GetObjectMeta(bkt.ID, "too-big.bin"); !errors.Is(err, meta.ErrObjectNotFound) {
		t.Fatalf("oversized object must not be committed, got %v", err)
	}

	// 0 disables the limit.
	svc.SetMaxObjectSize(0)
	if _, err := svc.PutObject(ctx, tok, "bkt", "unlimited.bin", "application/octet-stream",
		bytes.NewReader(bytes.Repeat([]byte("a"), 1024)), objops.PutOptions{}, putID); err != nil {
		t.Fatalf("put with limit disabled: %v", err)
	}
}

func setupTestServiceWithDir(t *testing.T) (*objops.Service, *meta.DB, *meta.Token, *meta.Bucket, string) {
	t.Helper()
	dir := t.TempDir()

	db, err := meta.Open(filepath.Join(dir, "jay.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	db.SetSigningSecret("test-signing-secret-at-least-32-chars-long!")
	t.Cleanup(func() { _ = db.Close() })

	st, err := store.New(dir)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	acc := &meta.Account{AccountID: uuid.New().String(), Name: "test", Status: "active"}
	if err := db.CreateAccount(acc); err != nil {
		t.Fatal(err)
	}
	tok := &meta.Token{
		TokenID:        "tok-1",
		AccountID:      acc.AccountID,
		Name:           "t",
		SecretHash:     "ignored",
		AllowedActions: meta.AllActions,
		Status:         "active",
	}
	if err := db.CreateToken(tok); err != nil {
		t.Fatal(err)
	}
	bkt := &meta.Bucket{
		ID:             uuid.New().String(),
		Name:           "bkt",
		OwnerAccountID: acc.AccountID,
		Visibility:     "private",
		Status:         "active",
	}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return objops.New(db, st, log), db, tok, bkt, dir
}

func countFiles(t *testing.T, root string) int {
	t.Helper()
	count := 0
	err := filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !d.IsDir() {
			count++
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("walk %s: %v", root, err)
	}
	return count
}

func TestPutObject_SanitizesAndFiltersUserMetadata(t *testing.T) {
	svc, db, tok, bkt := setupTestService(t)
	putID := objops.Identity{TokenID: tok.TokenID, AccountID: tok.AccountID, Action: meta.ActionObjectPut}

	obj, err := svc.PutObject(context.Background(), tok, bkt.Name, "meta.txt", "text/plain",
		bytes.NewReader([]byte("hi")), objops.PutOptions{
			UserMetadata: map[string]string{
				"X-Amz-Meta-Author":    "alice\r\nX-Injected: evil\x00",
				"x-amz-meta-clean\r\n": "val\tkeep\x07strip",
				"x-amz-meta-bad:colon": "ignored",
				"x-amz-meta-space key": "ignored",
				"x-amz-meta-":          "ignored",
				"Set-Cookie":           "evil=1",
				"x-custom":             "ignored",
			},
		}, putID)
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	want := map[string]string{
		"x-amz-meta-author": "aliceX-Injected: evil",
		"x-amz-meta-clean":  "val\tkeepstrip",
	}
	if len(obj.MetadataHeaders) != len(want) {
		t.Fatalf("MetadataHeaders = %+v, want %+v", obj.MetadataHeaders, want)
	}
	for k, v := range want {
		if obj.MetadataHeaders[k] != v {
			t.Fatalf("MetadataHeaders[%q] = %q, want %q", k, obj.MetadataHeaders[k], v)
		}
	}

	stored, err := db.GetObjectMeta(bkt.ID, "meta.txt")
	if err != nil {
		t.Fatalf("GetObjectMeta: %v", err)
	}
	if len(stored.MetadataHeaders) != len(want) || stored.MetadataHeaders["x-amz-meta-author"] != want["x-amz-meta-author"] ||
		stored.MetadataHeaders["x-amz-meta-clean"] != want["x-amz-meta-clean"] {
		t.Fatalf("stored MetadataHeaders = %+v, want %+v", stored.MetadataHeaders, want)
	}
}

type cancelMidStreamReader struct {
	cancel context.CancelFunc
	reads  int
}

func (r *cancelMidStreamReader) Read(p []byte) (int, error) {
	r.reads++
	if r.reads == 1 {
		n := copy(p, "chunk-1-")
		return n, nil
	}
	r.cancel()
	n := copy(p, "chunk-2-")
	return n, nil
}

func TestContextCancellation_EarlyAndMidStream(t *testing.T) {
	svc, db, tok, bkt, dir := setupTestServiceWithDir(t)
	putID := objops.Identity{TokenID: tok.TokenID, AccountID: tok.AccountID, Action: meta.ActionObjectPut}
	getID := objops.Identity{TokenID: tok.TokenID, AccountID: tok.AccountID, Action: meta.ActionObjectGet}
	delID := objops.Identity{TokenID: tok.TokenID, AccountID: tok.AccountID, Action: meta.ActionObjectDelete}

	// Seed one existing object so GetObject / HeadObject / DeleteObject have a target.
	if _, err := svc.PutObject(context.Background(), tok, bkt.Name, "existing.txt", "text/plain",
		bytes.NewReader([]byte("stay")), objops.PutOptions{}, putID); err != nil {
		t.Fatal(err)
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := svc.PutObject(cancelledCtx, tok, bkt.Name, "early.txt", "text/plain",
		bytes.NewReader([]byte("nope")), objops.PutOptions{}, putID); !errors.Is(err, context.Canceled) {
		t.Fatalf("PutObject cancelled: want context.Canceled, got %v", err)
	}
	if _, err := svc.GetObject(cancelledCtx, tok, bkt.Name, "existing.txt", io.Discard, getID); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetObject cancelled: want context.Canceled, got %v", err)
	}
	if _, err := svc.HeadObject(cancelledCtx, tok, bkt.Name, "existing.txt", getID); !errors.Is(err, context.Canceled) {
		t.Fatalf("HeadObject cancelled: want context.Canceled, got %v", err)
	}
	if err := svc.DeleteObject(cancelledCtx, tok, bkt.Name, "existing.txt", delID); !errors.Is(err, context.Canceled) {
		t.Fatalf("DeleteObject cancelled: want context.Canceled, got %v", err)
	}
	if _, err := svc.DeleteObjectsBatch(cancelledCtx, tok, bkt.Name, []string{"existing.txt"}, delID); !errors.Is(err, context.Canceled) {
		t.Fatalf("DeleteObjectsBatch cancelled: want context.Canceled, got %v", err)
	}
	if _, err := db.GetObjectMeta(bkt.ID, "existing.txt"); err != nil {
		t.Fatalf("existing object should still exist after cancelled deletes: %v", err)
	}

	// Mid-stream cancellation during PutObject must abort, leave no metadata, and
	// leave no temp or bucket files behind.
	filesBefore := countFiles(t, filepath.Join(dir, "buckets", bkt.ID, "objects"))
	midCtx, midCancel := context.WithCancel(context.Background())
	_, err := svc.PutObject(midCtx, tok, bkt.Name, "midstream.bin", "application/octet-stream",
		&cancelMidStreamReader{cancel: midCancel}, objops.PutOptions{}, putID)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-stream PutObject: want context.Canceled, got %v", err)
	}
	if _, err := db.GetObjectMeta(bkt.ID, "midstream.bin"); !errors.Is(err, meta.ErrObjectNotFound) {
		t.Fatalf("cancelled mid-stream PutObject committed metadata: %v", err)
	}
	if filesAfter := countFiles(t, filepath.Join(dir, "buckets", bkt.ID, "objects")); filesAfter != filesBefore {
		t.Fatalf("object files leaked: before=%d after=%d", filesBefore, filesAfter)
	}
	if tmpCount := countFiles(t, filepath.Join(dir, "tmp")); tmpCount != 0 {
		t.Fatalf("temp files leaked in tmp/: %d", tmpCount)
	}
}

func TestDeleteObjectsBatch(t *testing.T) {
	svc, db, tok, bkt, dir := setupTestServiceWithDir(t)
	ctx := context.Background()
	putID := objops.Identity{TokenID: tok.TokenID, AccountID: tok.AccountID, Action: meta.ActionObjectPut}

	for _, key := range []string{"allowed/1.txt", "allowed/2.txt", "allowed/denied-policy.txt", "protected/keep.txt"} {
		if _, err := svc.PutObject(ctx, tok, bkt.Name, key, "text/plain",
			bytes.NewReader([]byte("data-"+key)), objops.PutOptions{}, putID); err != nil {
			t.Fatalf("put %s: %v", key, err)
		}
	}

	// Deny allowed/denied-policy.txt via bucket policy.
	policy := auth.BucketPolicy{
		Version: "1",
		Statements: []auth.PolicyStatement{{
			Effect:   "deny",
			Actions:  []string{meta.ActionObjectDelete},
			Prefixes: []string{"allowed/denied-policy.txt"},
			Subjects: []string{"*"},
		}},
	}
	raw, _ := json.Marshal(policy)
	if err := db.UpdateBucketPolicy(bkt.Name, raw); err != nil {
		t.Fatal(err)
	}

	// Token scoped to prefix "allowed/".
	scopedTok := &meta.Token{
		TokenID:        "scoped-del",
		AccountID:      tok.AccountID,
		Name:           "scoped",
		SecretHash:     "ignored",
		AllowedActions: []string{meta.ActionObjectDelete},
		PrefixScope:    []string{"allowed/"},
		Status:         "active",
	}
	if err := db.CreateToken(scopedTok); err != nil {
		t.Fatal(err)
	}

	delID := objops.Identity{TokenID: scopedTok.TokenID, AccountID: scopedTok.AccountID}
	if _, err := svc.DeleteObjectsBatch(ctx, scopedTok, "no-such-bucket", []string{"allowed/1.txt"}, delID); !errors.Is(err, objops.ErrBucketNotFound) {
		t.Fatalf("missing bucket: want ErrBucketNotFound, got %v", err)
	}

	results, err := svc.DeleteObjectsBatch(ctx, scopedTok, bkt.Name, []string{
		"allowed/1.txt",
		"protected/keep.txt",
		"allowed/denied-policy.txt",
		"allowed/missing.txt",
		"allowed/2.txt",
	}, delID)
	if err != nil {
		t.Fatalf("DeleteObjectsBatch: %v", err)
	}
	if len(results) != 5 {
		t.Fatalf("results len = %d, want 5", len(results))
	}
	if results[0].Err != nil || results[3].Err != nil || results[4].Err != nil {
		t.Fatalf("expected authorized/missing keys to succeed, got %+v", results)
	}
	if !errors.Is(results[1].Err, objops.ErrAccessDenied) {
		t.Fatalf("protected/keep.txt: want ErrAccessDenied, got %v", results[1].Err)
	}
	if !errors.Is(results[2].Err, objops.ErrPolicyDenied) {
		t.Fatalf("allowed/denied-policy.txt: want ErrPolicyDenied, got %v", results[2].Err)
	}

	// Authorized keys are gone from DB.
	for _, gone := range []string{"allowed/1.txt", "allowed/2.txt"} {
		if _, err := db.GetObjectMeta(bkt.ID, gone); !errors.Is(err, meta.ErrObjectNotFound) {
			t.Fatalf("%s should have been deleted, got %v", gone, err)
		}
	}
	// Denied keys remain in DB and on disk.
	for _, kept := range []string{"protected/keep.txt", "allowed/denied-policy.txt"} {
		obj, err := db.GetObjectMeta(bkt.ID, kept)
		if err != nil {
			t.Fatalf("%s should still exist: %v", kept, err)
		}
		f, err := svc.OpenObjectFile(obj)
		if err != nil {
			t.Fatalf("%s physical file missing: %v", kept, err)
		}
		_ = f.Close()
	}
	// Only 2 physical files should remain in buckets/<id>/objects.
	if gotFiles := countFiles(t, filepath.Join(dir, "buckets", bkt.ID, "objects")); gotFiles != 2 {
		t.Fatalf("remaining physical files = %d, want 2", gotFiles)
	}
}
