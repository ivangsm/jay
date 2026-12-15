package proto_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ivangsm/jay/auth"
	"github.com/ivangsm/jay/meta"
	"github.com/ivangsm/jay/proto"
	"github.com/ivangsm/jay/proto/client"
	"github.com/ivangsm/jay/store"
)

func TestMultipart_VersionedPartReplacementCleansSupersededFile(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "mp-ver"); err != nil {
		t.Fatal(err)
	}
	uploadID, err := c.CreateMultipartUpload(ctx, "mp-ver", "obj.bin", nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.UploadPart(ctx, "mp-ver", "obj.bin", uploadID, 1, strings.NewReader("first-version"), 13); err != nil {
		t.Fatalf("upload v1: %v", err)
	}
	up1, err := env.db.GetMultipartUpload(uploadID)
	if err != nil {
		t.Fatal(err)
	}
	if len(up1.Parts) != 1 || up1.Parts[0].Token == "" {
		t.Fatalf("expected part 1 with token, got %+v", up1.Parts)
	}
	tok1 := up1.Parts[0].Token
	path1, err := store.PartPathVersioned(uploadID, 1, tok1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(env.dir, path1)); err != nil {
		t.Fatalf("v1 part file missing at %s: %v", path1, err)
	}

	v2Body := "second-version-payload"
	etag2, err := c.UploadPart(ctx, "mp-ver", "obj.bin", uploadID, 1, strings.NewReader(v2Body), int64(len(v2Body)))
	if err != nil {
		t.Fatalf("upload v2: %v", err)
	}
	up2, err := env.db.GetMultipartUpload(uploadID)
	if err != nil {
		t.Fatal(err)
	}
	if len(up2.Parts) != 1 || up2.Parts[0].Token == "" || up2.Parts[0].Token == tok1 {
		t.Fatalf("expected new part token != %q, got %+v", tok1, up2.Parts)
	}
	path2, err := store.PartPathVersioned(uploadID, 1, up2.Parts[0].Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(env.dir, path2)); err != nil {
		t.Fatalf("v2 part file missing at %s: %v", path2, err)
	}
	if _, err := os.Stat(filepath.Join(env.dir, path1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("superseded v1 part file %s should be removed, got err=%v", path1, err)
	}

	if _, err := c.CompleteMultipartUpload(ctx, "mp-ver", "obj.bin", uploadID, []client.CompletePart{{
		PartNumber: 1,
		ETag:       etag2,
	}}); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	res, err := c.GetObject(ctx, "mp-ver", "obj.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	got, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != v2Body {
		t.Fatalf("assembled body = %q, want %q", got, v2Body)
	}
}

func TestMultipart_UploadPartAndCompleteValidateMaxObjectSize(t *testing.T) {
	env := setupWith(t, 0, 0, func(s *proto.Server) {
		s.SetMaxObjectSize(16)
	})
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "mp-max"); err != nil {
		t.Fatal(err)
	}
	uploadID, err := c.CreateMultipartUpload(ctx, "mp-max", "obj.bin", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Part exceeding MaxObjectSize is rejected early before persisting part or file.
	oversized := strings.Repeat("X", 32)
	_, err = c.UploadPart(ctx, "mp-max", "obj.bin", uploadID, 1, strings.NewReader(oversized), int64(len(oversized)))
	requireClientErrorCode(t, err, "EntityTooLarge")

	if err := c.Ping(ctx); err != nil {
		t.Fatalf("connection broken after oversized UploadPart: %v", err)
	}
	if parts, err := c.ListParts(ctx, "mp-max", "obj.bin", uploadID); err != nil || len(parts) != 0 {
		t.Fatalf("oversized part must not be registered: parts=%+v err=%v", parts, err)
	}
	assertEmptyDir(t, filepath.Join(env.dir, "tmp"))

	// Two parts of 10 bytes each succeed individually, but their combined size (20 > 16)
	// must be rejected on CompleteMultipartUpload and revert state back to initiated.
	p1 := strings.Repeat("A", 10)
	p2 := strings.Repeat("B", 10)
	e1, err := c.UploadPart(ctx, "mp-max", "obj.bin", uploadID, 1, strings.NewReader(p1), int64(len(p1)))
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}
	e2, err := c.UploadPart(ctx, "mp-max", "obj.bin", uploadID, 2, strings.NewReader(p2), int64(len(p2)))
	if err != nil {
		t.Fatalf("UploadPart 2: %v", err)
	}

	_, err = c.CompleteMultipartUpload(ctx, "mp-max", "obj.bin", uploadID, []client.CompletePart{
		{PartNumber: 1, ETag: e1},
		{PartNumber: 2, ETag: e2},
	})
	requireClientErrorCode(t, err, "EntityTooLarge")

	up, err := env.db.GetMultipartUpload(uploadID)
	if err != nil {
		t.Fatal(err)
	}
	if up.State != "initiated" {
		t.Fatalf("expected upload state reverted to initiated after EntityTooLarge, got %q", up.State)
	}

	// Completing only part 1 (10 <= 16) succeeds after the aborted complete.
	if _, err := c.CompleteMultipartUpload(ctx, "mp-max", "obj.bin", uploadID, []client.CompletePart{
		{PartNumber: 1, ETag: e1},
	}); err != nil {
		t.Fatalf("retry CompleteMultipartUpload with part 1 only: %v", err)
	}
}

func TestMultipart_CompleteRejectsConcurrentCompletingState(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "mp-conc"); err != nil {
		t.Fatal(err)
	}
	uploadID, err := c.CreateMultipartUpload(ctx, "mp-conc", "obj.bin", nil)
	if err != nil {
		t.Fatal(err)
	}
	e1, err := c.UploadPart(ctx, "mp-conc", "obj.bin", uploadID, 1, strings.NewReader("hello"), 5)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an in-flight concurrent Complete owning the "completing" state.
	if _, _, err := env.db.BeginCompleteMultipartUpload(uploadID); err != nil {
		t.Fatal(err)
	}

	_, err = c.CompleteMultipartUpload(ctx, "mp-conc", "obj.bin", uploadID, []client.CompletePart{
		{PartNumber: 1, ETag: e1},
	})
	requireClientErrorCode(t, err, "OperationAborted")
}

func TestProtoPolicyDeny_BucketListAndMultipart(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "deny-bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PutObject(ctx, "deny-bkt", "public/ok.txt", strings.NewReader("ok"), 2, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PutObject(ctx, "deny-bkt", "secret/hidden.txt", strings.NewReader("secret"), 6, nil); err != nil {
		t.Fatal(err)
	}

	// Prefix-scoped deny on object:list + bucket:read-meta + bucket:write-meta + multipart:create.
	policy := auth.BucketPolicy{
		Version: "1",
		Statements: []auth.PolicyStatement{
			{
				Effect:   " Deny ",
				Actions:  []string{meta.ActionObjectList},
				Prefixes: []string{"secret/"},
				Subjects: []string{"*"},
			},
			{
				Effect:   "deny",
				Actions:  []string{meta.ActionBucketReadMeta, meta.ActionBucketWriteMeta},
				Subjects: []string{env.tokenID},
			},
			{
				Effect:   "deny",
				Actions:  []string{meta.ActionMultipartCreate},
				Prefixes: []string{"secret/"},
				Subjects: []string{env.tokenID},
			},
		},
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.db.UpdateBucketPolicy("deny-bkt", raw); err != nil {
		t.Fatal(err)
	}

	if _, err := c.HeadBucket(ctx, "deny-bkt"); err == nil {
		t.Fatal("HeadBucket must be denied by bucket policy")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}
	if err := c.DeleteBucket(ctx, "deny-bkt"); err == nil {
		t.Fatal("DeleteBucket must be denied by bucket policy")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}

	if _, err := c.ListObjects(ctx, "deny-bkt", &client.ListOptions{Prefix: "secret/"}); err == nil {
		t.Fatal("ListObjects with denied prefix must return AccessDenied")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}

	// Unfiltered ListObjects must omit secret/hidden.txt.
	listed, err := c.ListObjects(ctx, "deny-bkt", nil)
	if err != nil {
		t.Fatalf("ListObjects unfiltered: %v", err)
	}
	if len(listed.Objects) != 1 || listed.Objects[0].Key != "public/ok.txt" {
		t.Fatalf("expected only public/ok.txt, got %+v", listed.Objects)
	}

	// Delimited listing must omit secret/ common prefix.
	delimListed, err := c.ListObjects(ctx, "deny-bkt", &client.ListOptions{Delimiter: "/"})
	if err != nil {
		t.Fatalf("ListObjects delimited: %v", err)
	}
	if len(delimListed.CommonPrefixes) != 1 || delimListed.CommonPrefixes[0] != "public/" {
		t.Fatalf("expected only public/ common prefix, got %+v", delimListed.CommonPrefixes)
	}

	if _, err := c.CreateMultipartUpload(ctx, "deny-bkt", "secret/up.bin", nil); err == nil {
		t.Fatal("CreateMultipartUpload under denied prefix must fail")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}

	// Malformed policy JSON must fail closed across bucket/list/multipart handlers.
	if err := env.db.UpdateBucketPolicy("deny-bkt", json.RawMessage(`{"statements":"nope"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.HeadBucket(ctx, "deny-bkt"); err == nil {
		t.Fatal("HeadBucket with malformed policy must fail closed")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}
	if _, err := c.ListObjects(ctx, "deny-bkt", nil); err == nil {
		t.Fatal("ListObjects with malformed policy must fail closed")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}
}

func TestProtoPrefixScope_ListAndBucketsAndMultipart(t *testing.T) {
	env := setup(t)
	owner := dial(t, env)
	ctx := context.Background()

	if _, err := owner.CreateBucket(ctx, "ps-bkt"); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"aaa/1.txt", "aaa/2.txt", "public/a.txt", "public/sub/b.txt", "zzz/secret.txt"} {
		if _, err := owner.PutObject(ctx, "ps-bkt", k, strings.NewReader("data"), 4, nil); err != nil {
			t.Fatal(err)
		}
	}

	secret := "scoped-secret-value"
	hash, err := auth.HashSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.db.CreateToken(&meta.Token{
		TokenID:        "scoped-tok",
		AccountID:      "test-account",
		Name:           "scoped",
		SecretHash:     hash,
		AllowedActions: meta.AllActions,
		PrefixScope:    []string{"public/"},
		Status:         "active",
	}); err != nil {
		t.Fatal(err)
	}

	sc, err := client.Dial(ctx, env.addr, "scoped-tok", secret, client.WithPoolSize(1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sc.Close() })

	// CreateBucket / DeleteBucket rejected for PrefixScope tokens.
	if _, err := sc.CreateBucket(ctx, "new-bkt"); err == nil {
		t.Fatal("PrefixScope CreateBucket must be denied")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}
	if err := sc.DeleteBucket(ctx, "ps-bkt"); err == nil {
		t.Fatal("PrefixScope DeleteBucket must be denied")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}

	// ListObjects skips aaa/* even with MaxKeys=2 and returns public/* only.
	res, err := sc.ListObjects(ctx, "ps-bkt", &client.ListOptions{MaxKeys: 2})
	if err != nil {
		t.Fatalf("ListObjects scoped: %v", err)
	}
	if len(res.Objects) != 2 || res.Objects[0].Key != "public/a.txt" || res.Objects[1].Key != "public/sub/b.txt" {
		t.Fatalf("unexpected scoped ListObjects contents: %+v", res.Objects)
	}

	// Delimited listing at root exposes only public/.
	delim, err := sc.ListObjects(ctx, "ps-bkt", &client.ListOptions{Delimiter: "/"})
	if err != nil {
		t.Fatalf("ListObjects delimited: %v", err)
	}
	if len(delim.Objects) != 0 || len(delim.CommonPrefixes) != 1 || delim.CommonPrefixes[0] != "public/" {
		t.Fatalf("unexpected delimited result: objects=%+v prefixes=%+v", delim.Objects, delim.CommonPrefixes)
	}

	// Out-of-scope prefix returns empty result.
	emptyRes, err := sc.ListObjects(ctx, "ps-bkt", &client.ListOptions{Prefix: "aaa/"})
	if err != nil {
		t.Fatalf("ListObjects out-of-scope: %v", err)
	}
	if len(emptyRes.Objects) != 0 || len(emptyRes.CommonPrefixes) != 0 {
		t.Fatalf("expected empty listing for out-of-scope prefix, got %+v", emptyRes)
	}

	// Multipart outside PrefixScope is denied; inside PrefixScope is allowed.
	if _, err := sc.CreateMultipartUpload(ctx, "ps-bkt", "aaa/up.bin", nil); err == nil {
		t.Fatal("CreateMultipartUpload outside PrefixScope must be denied")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}
	if _, err := sc.CreateMultipartUpload(ctx, "ps-bkt", "public/up.bin", nil); err != nil {
		t.Fatalf("CreateMultipartUpload inside PrefixScope: %v", err)
	}
}

func TestProtoRejectsEmptyObjectKey(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "empty-key-bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PutObject(ctx, "empty-key-bkt", "valid.txt", strings.NewReader("v"), 1, nil); err != nil {
		t.Fatal(err)
	}

	if _, err := c.PutObject(ctx, "empty-key-bkt", "", strings.NewReader("x"), 1, nil); err == nil {
		t.Fatal("PutObject empty key must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if _, err := c.GetObject(ctx, "empty-key-bkt", ""); err == nil {
		t.Fatal("GetObject empty key must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if _, err := c.GetObjectRange(ctx, "empty-key-bkt", "", 0, 1); err == nil {
		t.Fatal("GetObjectRange empty key must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if _, err := c.HeadObject(ctx, "empty-key-bkt", ""); err == nil {
		t.Fatal("HeadObject empty key must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if err := c.DeleteObject(ctx, "empty-key-bkt", ""); err == nil {
		t.Fatal("DeleteObject empty key must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if _, err := c.CopyObject(ctx, "empty-key-bkt", "", "empty-key-bkt", "dst.txt"); err == nil {
		t.Fatal("CopyObject empty srcKey must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if _, err := c.CopyObject(ctx, "empty-key-bkt", "valid.txt", "empty-key-bkt", ""); err == nil {
		t.Fatal("CopyObject empty dstKey must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if _, err := c.CreateMultipartUpload(ctx, "empty-key-bkt", "", nil); err == nil {
		t.Fatal("CreateMultipartUpload empty key must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if _, err := c.UploadPart(ctx, "empty-key-bkt", "", "any-id", 1, strings.NewReader("p"), 1); err == nil {
		t.Fatal("UploadPart empty key must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if _, err := c.CompleteMultipartUpload(ctx, "empty-key-bkt", "", "any-id", nil); err == nil {
		t.Fatal("CompleteMultipartUpload empty key must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if err := c.AbortMultipartUpload(ctx, "empty-key-bkt", "", "any-id"); err == nil {
		t.Fatal("AbortMultipartUpload empty key must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}
	if _, err := c.ListParts(ctx, "empty-key-bkt", "", "any-id"); err == nil {
		t.Fatal("ListParts empty key must fail")
	} else {
		requireClientErrorCode(t, err, "InvalidArgument")
	}

	if err := c.Ping(ctx); err != nil {
		t.Fatalf("connection broken after empty-key rejections: %v", err)
	}
}

func TestProtoPerRequest_RevokedTokenAndSuspendedAccount(t *testing.T) {
	env := setup(t)
	c, err := client.Dial(context.Background(), env.addr, env.tokenID, env.secret, client.WithPoolSize(1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "reval-bkt"); err != nil {
		t.Fatal(err)
	}

	// Suspend account while persistent connection is open and idle in pool.
	acc, err := env.db.GetAccount("test-account")
	if err != nil {
		t.Fatal(err)
	}
	acc.Status = "suspended"
	if err := env.db.CreateAccount(acc); err != nil {
		t.Fatal(err)
	}

	if err := c.Ping(ctx); err == nil {
		t.Fatal("Ping on persistent conn must fail after account suspension")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}
	if _, err := c.PutObject(ctx, "reval-bkt", "k", strings.NewReader("v"), 1, nil); err == nil {
		t.Fatal("PutObject on persistent conn must fail after account suspension")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}

	// Reactivating account allows the persistent connection to resume.
	acc.Status = "active"
	if err := env.db.CreateAccount(acc); err != nil {
		t.Fatal(err)
	}
	if err := c.Ping(ctx); err != nil {
		t.Fatalf("Ping after account reactivation: %v", err)
	}

	// Revoking token immediately blocks subsequent requests on the persistent connection.
	if err := env.db.RevokeToken(env.tokenID); err != nil {
		t.Fatal(err)
	}
	if err := c.Ping(ctx); err == nil {
		t.Fatal("Ping on persistent conn must fail after token revocation")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}
	if _, err := c.ListBuckets(ctx); err == nil {
		t.Fatal("ListBuckets on persistent conn must fail after token revocation")
	} else {
		requireClientErrorCode(t, err, "AccessDenied")
	}
}

func TestProtoIPLimiter_ProtectsHandshake(t *testing.T) {
	env := setupWith(t, 0, 0, func(s *proto.Server) {
		s.SetIPRateLimit(0.01, 1)
	})

	// First handshake consumes the 1-connection burst.
	c1, err := client.Dial(context.Background(), env.addr, env.tokenID, env.secret, client.WithPoolSize(1))
	if err != nil {
		t.Fatalf("first Dial should succeed: %v", err)
	}
	t.Cleanup(func() { _ = c1.Close() })

	// Immediate second handshake from same IP must be rejected with ErrServerBusy
	// before credential validation.
	conn, err := net.DialTimeout("tcp", env.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	status, err := proto.ReadHandshakeResponse(conn)
	if err != nil {
		t.Fatalf("read handshake response: %v", err)
	}
	if status != proto.HandshakeServerBusy {
		t.Fatalf("status = 0x%02x, want HandshakeServerBusy (0x%02x)", status, proto.HandshakeServerBusy)
	}

	// Existing authenticated connection continues working normally.
	if err := c1.Ping(context.Background()); err != nil {
		t.Fatalf("existing conn Ping failed: %v", err)
	}
	_ = sha256.New
	_ = hex.EncodeToString
	_ = bytes.Equal
}
