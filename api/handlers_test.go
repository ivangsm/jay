package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/ivangsm/jay/meta"
)

// fullSetupTestHandler extends setupTestHandler with a full-actions token so
// object tests can exercise GET, DELETE, and LIST.
func fullSetupTestHandler(t *testing.T) (*Handler, *meta.DB, *meta.Token, string) {
	t.Helper()
	h, db, tok, _ := setupTestHandler(t)

	fullSecret := "full-secret-value-xyz"
	hash := testHash(t, fullSecret)
	fullTok := &meta.Token{
		TokenID:        "full-token",
		AccountID:      tok.AccountID,
		Name:           "full",
		SecretHash:     hash,
		SecretKey:      fullSecret,
		AllowedActions: meta.AllActions,
		Status:         "active",
	}
	if err := db.CreateToken(fullTok); err != nil {
		t.Fatalf("create full token: %v", err)
	}
	return h, db, fullTok, fullSecret
}

// authHeader returns the Bearer Authorization header value.
func authHeader(tok *meta.Token, secret string) string {
	return "Bearer " + tok.TokenID + ":" + secret
}

// ── Bucket handlers ────────────────────────────────────────────────────────

func TestCreateBucket_Success(t *testing.T) {
	h, db, tok, secret := setupTestHandler(t)

	req := httptest.NewRequest(http.MethodPut, "/test-bucket", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}

	// Verify bucket exists in DB
	b, err := db.GetBucket("test-bucket")
	if err != nil {
		t.Fatalf("bucket should exist: %v", err)
	}
	if b.Name != "test-bucket" {
		t.Fatalf("unexpected bucket name: %s", b.Name)
	}
}

func TestCreateBucket_InvalidName(t *testing.T) {
	h, _, tok, secret := setupTestHandler(t)

	// "ab" is only 2 chars — ValidBucketName requires min 3
	req := httptest.NewRequest(http.MethodPut, "/ab", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateBucket_Duplicate(t *testing.T) {
	h, _, tok, secret := setupTestHandler(t)

	for i := range 2 {
		req := httptest.NewRequest(http.MethodPut, "/dup-bucket", nil)
		req.Header.Set("Authorization", authHeader(tok, secret))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if i == 0 && w.Code != http.StatusOK {
			t.Fatalf("first create: want 200, got %d", w.Code)
		}
		if i == 1 && w.Code != http.StatusConflict {
			t.Fatalf("second create: want 409, got %d: %s", w.Code, w.Body.String())
		}
	}
}

func TestCreateBucket_Unauthorized(t *testing.T) {
	h, _, _, _ := setupTestHandler(t)

	req := httptest.NewRequest(http.MethodPut, "/some-bucket", nil)
	// No Authorization header
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401/403, got %d", w.Code)
	}
}

func TestHeadBucket_Exists(t *testing.T) {
	h, db, tok, secret := setupTestHandler(t)

	b := &meta.Bucket{
		ID:             uuid.New().String(),
		Name:           "head-bucket",
		OwnerAccountID: tok.AccountID,
		Visibility:     "private",
		Status:         "active",
	}
	if err := db.CreateBucket(b); err != nil {
		t.Fatalf("create bucket: %v", err)
	}

	req := httptest.NewRequest(http.MethodHead, "/head-bucket", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
}

func TestHeadBucket_NotFound(t *testing.T) {
	h, _, tok, secret := setupTestHandler(t)

	req := httptest.NewRequest(http.MethodHead, "/nonexistent-bucket", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d", w.Code)
	}
}

func TestDeleteBucket_Empty(t *testing.T) {
	h, db, tok, secret := setupTestHandler(t)

	b := &meta.Bucket{
		ID:             uuid.New().String(),
		Name:           "del-bucket",
		OwnerAccountID: tok.AccountID,
		Visibility:     "private",
		Status:         "active",
	}
	if err := db.CreateBucket(b); err != nil {
		t.Fatalf("create bucket: %v", err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/del-bucket", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("want 204, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteBucket_NotFound(t *testing.T) {
	h, _, tok, secret := setupTestHandler(t)

	req := httptest.NewRequest(http.MethodDelete, "/no-such-bucket", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestListBuckets_Empty(t *testing.T) {
	h, _, tok, secret := fullSetupTestHandler(t)
	// Use the full token (has bucket:list)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}

	var result ListAllMyBucketsResult
	body := w.Body.Bytes()
	// Strip XML header if present
	if idx := strings.Index(string(body), "<ListAllMyBucketsResult"); idx >= 0 {
		body = body[idx:]
	}
	if err := xml.Unmarshal(body, &result); err != nil {
		t.Fatalf("unmarshal: %v (body=%s)", err, w.Body.String())
	}
	if len(result.Buckets.Bucket) != 0 {
		t.Fatalf("want 0 buckets, got %d", len(result.Buckets.Bucket))
	}
}

func TestListBuckets_WithBuckets(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)

	names := []string{"list-bucket-one", "list-bucket-two"}
	for _, name := range names {
		b := &meta.Bucket{
			ID:             uuid.New().String(),
			Name:           name,
			OwnerAccountID: tok.AccountID,
			Visibility:     "private",
			Status:         "active",
		}
		if err := db.CreateBucket(b); err != nil {
			t.Fatalf("create bucket %s: %v", name, err)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}

	var result ListAllMyBucketsResult
	body := w.Body.Bytes()
	if idx := strings.Index(string(body), "<ListAllMyBucketsResult"); idx >= 0 {
		body = body[idx:]
	}
	if err := xml.Unmarshal(body, &result); err != nil {
		t.Fatalf("unmarshal: %v (body=%s)", err, w.Body.String())
	}
	if len(result.Buckets.Bucket) != 2 {
		t.Fatalf("want 2 buckets, got %d", len(result.Buckets.Bucket))
	}

	got := make(map[string]bool)
	for _, b := range result.Buckets.Bucket {
		got[b.Name] = true
	}
	for _, name := range names {
		if !got[name] {
			t.Fatalf("bucket %q not found in list response", name)
		}
	}
}

// ── Object handlers ────────────────────────────────────────────────────────

// createBucketForTest creates a bucket directly in DB and returns it.
func createBucketForTest(t *testing.T, db *meta.DB, accountID, name string) *meta.Bucket {
	t.Helper()
	b := &meta.Bucket{
		ID:             uuid.New().String(),
		Name:           name,
		OwnerAccountID: accountID,
		Visibility:     "private",
		Status:         "active",
	}
	if err := db.CreateBucket(b); err != nil {
		t.Fatalf("create bucket %s: %v", name, err)
	}
	return b
}

func TestPutObject_Success(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "put-bucket")

	body := strings.NewReader("hello world")
	req := httptest.NewRequest(http.MethodPut, "/put-bucket/mykey", body)
	req.Header.Set("Authorization", authHeader(tok, secret))
	req.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	if w.Header().Get("ETag") == "" {
		t.Fatal("want non-empty ETag header")
	}
}

func TestPutObject_Unauthorized(t *testing.T) {
	h, db, tok, _ := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "put-unauth-bucket")

	body := strings.NewReader("hello")
	req := httptest.NewRequest(http.MethodPut, "/put-unauth-bucket/key", body)
	// No Authorization header
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401/403, got %d", w.Code)
	}
}

func TestGetObject_Success(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "get-bucket")

	// Put first
	putBody := strings.NewReader("hello world")
	putReq := httptest.NewRequest(http.MethodPut, "/get-bucket/getkey", putBody)
	putReq.Header.Set("Authorization", authHeader(tok, secret))
	putReq.Header.Set("Content-Type", "text/plain")
	putW := httptest.NewRecorder()
	h.ServeHTTP(putW, putReq)
	if putW.Code != http.StatusOK {
		t.Fatalf("put failed: %d %s", putW.Code, putW.Body.String())
	}

	// Now get
	req := httptest.NewRequest(http.MethodGet, "/get-bucket/getkey", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	if cl := w.Header().Get("Content-Length"); cl == "" {
		t.Fatal("want Content-Length header")
	}
	if got := w.Body.String(); got != "hello world" {
		t.Fatalf("want body %q, got %q", "hello world", got)
	}
}

func TestGetObject_NotFound(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "get-notfound-bucket")

	req := httptest.NewRequest(http.MethodGet, "/get-notfound-bucket/nosuchkey", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestGetObject_BucketNotFound(t *testing.T) {
	h, _, tok, secret := fullSetupTestHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/no-such-bucket-xyz/key", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHeadObject_Success(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "head-obj-bucket")

	// Put first
	putBody := strings.NewReader("head content")
	putReq := httptest.NewRequest(http.MethodPut, "/head-obj-bucket/headkey", putBody)
	putReq.Header.Set("Authorization", authHeader(tok, secret))
	putReq.Header.Set("Content-Type", "text/plain")
	putW := httptest.NewRecorder()
	h.ServeHTTP(putW, putReq)
	if putW.Code != http.StatusOK {
		t.Fatalf("put failed: %d %s", putW.Code, putW.Body.String())
	}

	// Head
	req := httptest.NewRequest(http.MethodHead, "/head-obj-bucket/headkey", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	if w.Body.Len() != 0 {
		t.Fatalf("HEAD response must have no body, got %q", w.Body.String())
	}
	if w.Header().Get("Content-Length") == "" {
		t.Fatal("want Content-Length header")
	}
	if w.Header().Get("ETag") == "" {
		t.Fatal("want ETag header")
	}
}

func TestHeadObject_NotFound(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "head-notfound-bucket")

	req := httptest.NewRequest(http.MethodHead, "/head-notfound-bucket/nosuchkey", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d", w.Code)
	}
}

func TestDeleteObject_Success(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "del-obj-bucket")

	// Put first
	putBody := strings.NewReader("to be deleted")
	putReq := httptest.NewRequest(http.MethodPut, "/del-obj-bucket/delkey", putBody)
	putReq.Header.Set("Authorization", authHeader(tok, secret))
	putReq.Header.Set("Content-Type", "text/plain")
	putW := httptest.NewRecorder()
	h.ServeHTTP(putW, putReq)
	if putW.Code != http.StatusOK {
		t.Fatalf("put failed: %d %s", putW.Code, putW.Body.String())
	}

	// Delete
	req := httptest.NewRequest(http.MethodDelete, "/del-obj-bucket/delkey", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("want 204, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteObject_NotFound(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "del-notfound-bucket")

	req := httptest.NewRequest(http.MethodDelete, "/del-notfound-bucket/nosuchkey", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	// S3 DELETE is idempotent → 204, but some implementations return 404.
	// Accept either to match the actual handler behavior.
	if w.Code != http.StatusNoContent && w.Code != http.StatusNotFound {
		t.Fatalf("want 204 or 404, got %d: %s", w.Code, w.Body.String())
	}
}

// ── List objects ───────────────────────────────────────────────────────────

func TestListObjects_Empty(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "list-empty-bucket")

	req := httptest.NewRequest(http.MethodGet, "/list-empty-bucket", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}

	var result ListBucketResult
	body := w.Body.Bytes()
	if idx := strings.Index(string(body), "<ListBucketResult"); idx >= 0 {
		body = body[idx:]
	}
	if err := xml.Unmarshal(body, &result); err != nil {
		t.Fatalf("unmarshal: %v (body=%s)", err, w.Body.String())
	}
	if len(result.Contents) != 0 {
		t.Fatalf("want 0 objects, got %d", len(result.Contents))
	}
	if result.Name != "list-empty-bucket" {
		t.Fatalf("unexpected bucket name in response: %s", result.Name)
	}
}

func TestListObjects_WithObjects(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "list-objs-bucket")

	keys := []string{"alpha", "beta", "gamma"}
	for _, key := range keys {
		putBody := strings.NewReader("content of " + key)
		putReq := httptest.NewRequest(http.MethodPut, "/list-objs-bucket/"+key, putBody)
		putReq.Header.Set("Authorization", authHeader(tok, secret))
		putReq.Header.Set("Content-Type", "text/plain")
		putW := httptest.NewRecorder()
		h.ServeHTTP(putW, putReq)
		if putW.Code != http.StatusOK {
			t.Fatalf("put %s failed: %d %s", key, putW.Code, putW.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/list-objs-bucket", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}

	var result ListBucketResult
	body := w.Body.Bytes()
	if idx := strings.Index(string(body), "<ListBucketResult"); idx >= 0 {
		body = body[idx:]
	}
	if err := xml.Unmarshal(body, &result); err != nil {
		t.Fatalf("unmarshal: %v (body=%s)", err, w.Body.String())
	}
	if len(result.Contents) != 3 {
		t.Fatalf("want 3 objects, got %d", len(result.Contents))
	}

	got := make(map[string]bool)
	for _, c := range result.Contents {
		got[c.Key] = true
	}
	for _, key := range keys {
		if !got[key] {
			t.Fatalf("key %q not found in list response", key)
		}
	}
}

// ── CopyObject ─────────────────────────────────────────────────────────────

// putObjectForTest stores an object through the S3 handler.
func putObjectForTest(t *testing.T, h *Handler, tok *meta.Token, secret, bucket, key, body string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/"+bucket+"/"+key, strings.NewReader(body))
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("put %s/%s: want 200, got %d: %s", bucket, key, w.Code, w.Body.String())
	}
}

// copyRequest issues PUT /<dst>/<key> with x-amz-copy-source.
func copyRequest(t *testing.T, h *Handler, tok *meta.Token, secret, source, dstBucket, dstKey string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/"+dstBucket+"/"+dstKey, nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	req.Header.Set("x-amz-copy-source", source)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// denyPolicy builds a bucket policy that denies `action` for every subject.
func denyPolicy(action string) json.RawMessage {
	return json.RawMessage(`{"version":"1","statements":[{"effect":"deny","actions":["` +
		action + `"],"subjects":["*"]}]}`)
}

func TestCopyObject_NoPolicy_Success(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "copy-src")
	dst := createBucketForTest(t, db, tok.AccountID, "copy-dst")
	putObjectForTest(t, h, tok, secret, "copy-src", "a.txt", "hello copy")

	w := copyRequest(t, h, tok, secret, "/copy-src/a.txt", "copy-dst", "b.txt")
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	obj, err := db.GetObjectMeta(dst.ID, "b.txt")
	if err != nil {
		t.Fatalf("copied object should exist: %v", err)
	}
	if obj.SizeBytes != int64(len("hello copy")) {
		t.Fatalf("want size %d, got %d", len("hello copy"), obj.SizeBytes)
	}
}

func TestCopyObject_SourcePolicyDeniesGet(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "copy-src")
	dst := createBucketForTest(t, db, tok.AccountID, "copy-dst")
	putObjectForTest(t, h, tok, secret, "copy-src", "a.txt", "secret data")

	if err := db.UpdateBucketPolicy("copy-src", denyPolicy(meta.ActionObjectGet)); err != nil {
		t.Fatalf("update policy: %v", err)
	}

	w := copyRequest(t, h, tok, secret, "/copy-src/a.txt", "copy-dst", "b.txt")
	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := db.GetObjectMeta(dst.ID, "b.txt"); !errors.Is(err, meta.ErrObjectNotFound) {
		t.Fatalf("denied copy must not create the destination object, got err=%v", err)
	}
}

func TestCopyObject_DestPolicyDeniesPut(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "copy-src")
	dst := createBucketForTest(t, db, tok.AccountID, "copy-dst")
	putObjectForTest(t, h, tok, secret, "copy-src", "a.txt", "payload")

	if err := db.UpdateBucketPolicy("copy-dst", denyPolicy(meta.ActionObjectPut)); err != nil {
		t.Fatalf("update policy: %v", err)
	}

	w := copyRequest(t, h, tok, secret, "/copy-src/a.txt", "copy-dst", "b.txt")
	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := db.GetObjectMeta(dst.ID, "b.txt"); !errors.Is(err, meta.ErrObjectNotFound) {
		t.Fatalf("denied copy must not create the destination object, got err=%v", err)
	}
}

func TestCopyObject_MalformedPolicyFailsClosed(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "copy-src")
	createBucketForTest(t, db, tok.AccountID, "copy-dst")
	putObjectForTest(t, h, tok, secret, "copy-src", "a.txt", "payload")

	// Syntactically valid JSON (so it can be persisted) but not a BucketPolicy:
	// unmarshalling into the policy struct fails, which must fail closed.
	if err := db.UpdateBucketPolicy("copy-src", json.RawMessage(`{"statements":"nope"}`)); err != nil {
		t.Fatalf("update policy: %v", err)
	}

	w := copyRequest(t, h, tok, secret, "/copy-src/a.txt", "copy-dst", "b.txt")
	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403 for malformed policy, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCopyObject_SourceFileMissing_404(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	src := createBucketForTest(t, db, tok.AccountID, "copy-src")
	createBucketForTest(t, db, tok.AccountID, "copy-dst")
	putObjectForTest(t, h, tok, secret, "copy-src", "a.txt", "will vanish")

	// Drop the physical file, keep the metadata: metadata/disk skew must map to
	// NoSuchKey (404), not InternalError (500).
	obj, err := db.GetObjectMeta(src.ID, "a.txt")
	if err != nil {
		t.Fatalf("get object meta: %v", err)
	}
	if err := h.store.DeleteObject(obj.LocationRef); err != nil {
		t.Fatalf("delete physical file: %v", err)
	}

	w := copyRequest(t, h, tok, secret, "/copy-src/a.txt", "copy-dst", "b.txt")
	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d: %s", w.Code, w.Body.String())
	}
}

// ── Cross-account bucket ownership ─────────────────────────────────────────

// foreignToken creates a token belonging to a DIFFERENT account than the one
// setupTestHandler seeds, with full permissions and no bucket scope.
func foreignToken(t *testing.T, db *meta.DB, bucketScope []string) (*meta.Token, string) {
	t.Helper()
	acc := &meta.Account{AccountID: uuid.New().String(), Name: "attacker", Status: "active"}
	if err := db.CreateAccount(acc); err != nil {
		t.Fatalf("create foreign account: %v", err)
	}
	secret := "foreign-secret-value"
	hash := testHash(t, secret)
	tok := &meta.Token{
		TokenID:        "foreign-token",
		AccountID:      acc.AccountID,
		Name:           "foreign",
		SecretHash:     hash,
		SecretKey:      secret,
		AllowedActions: meta.AllActions,
		BucketScope:    bucketScope,
		Status:         "active",
	}
	if err := db.CreateToken(tok); err != nil {
		t.Fatalf("create foreign token: %v", err)
	}
	return tok, secret
}

// seedBucket inserts a bucket owned by ownerAccountID directly in meta.
func seedBucket(t *testing.T, db *meta.DB, name, ownerAccountID string) {
	t.Helper()
	if err := db.CreateBucket(&meta.Bucket{
		ID:             uuid.New().String(),
		Name:           name,
		OwnerAccountID: ownerAccountID,
		Visibility:     "private",
		Status:         "active",
	}); err != nil {
		t.Fatalf("create bucket %s: %v", name, err)
	}
}

func TestDeleteBucket_CrossAccountDenied(t *testing.T) {
	h, db, owner, _ := setupTestHandler(t)
	seedBucket(t, db, "victim-bucket", owner.AccountID)

	attacker, attackerSecret := foreignToken(t, db, nil)

	req := httptest.NewRequest(http.MethodDelete, "/victim-bucket", nil)
	req.Header.Set("Authorization", authHeader(attacker, attackerSecret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403 for cross-account delete, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := db.GetBucket("victim-bucket"); err != nil {
		t.Fatalf("bucket must still exist after denied delete: %v", err)
	}
}

func TestDeleteBucket_OwnerAllowed(t *testing.T) {
	h, db, owner, secret := setupTestHandler(t)
	seedBucket(t, db, "own-bucket", owner.AccountID)

	req := httptest.NewRequest(http.MethodDelete, "/own-bucket", nil)
	req.Header.Set("Authorization", authHeader(owner, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("want 204 for owner delete, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := db.GetBucket("own-bucket"); !errors.Is(err, meta.ErrBucketNotFound) {
		t.Fatalf("bucket should be gone, got %v", err)
	}
}

func TestDeleteBucket_ExplicitBucketScopeAllowed(t *testing.T) {
	h, db, owner, _ := setupTestHandler(t)
	seedBucket(t, db, "shared-bucket", owner.AccountID)

	// Operator delegated this exact bucket to another account's token.
	delegate, delegateSecret := foreignToken(t, db, []string{"shared-bucket"})

	req := httptest.NewRequest(http.MethodDelete, "/shared-bucket", nil)
	req.Header.Set("Authorization", authHeader(delegate, delegateSecret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("want 204 for delegated delete, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteBucket_LegacyOwnerlessAllowed(t *testing.T) {
	h, db, _, _ := setupTestHandler(t)
	seedBucket(t, db, "legacy-bucket", "")

	attacker, attackerSecret := foreignToken(t, db, nil)

	req := httptest.NewRequest(http.MethodDelete, "/legacy-bucket", nil)
	req.Header.Set("Authorization", authHeader(attacker, attackerSecret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("want 204 for ownerless bucket, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHeadBucket_CrossAccountDenied(t *testing.T) {
	h, db, owner, _ := setupTestHandler(t)
	seedBucket(t, db, "private-bucket", owner.AccountID)

	attacker, attackerSecret := foreignToken(t, db, nil)

	req := httptest.NewRequest(http.MethodHead, "/private-bucket", nil)
	req.Header.Set("Authorization", authHeader(attacker, attackerSecret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403 for cross-account head, got %d", w.Code)
	}
}

func TestHeadBucket_OwnerAllowed(t *testing.T) {
	h, db, owner, secret := setupTestHandler(t)
	seedBucket(t, db, "owned-head-bucket", owner.AccountID)

	req := httptest.NewRequest(http.MethodHead, "/owned-head-bucket", nil)
	req.Header.Set("Authorization", authHeader(owner, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200 for owner head, got %d", w.Code)
	}
}

// ── Pre-auth rate limiting ─────────────────────────────────────────────────

// Requests with bogus credentials must be throttled by IP BEFORE authentication
// runs, so bcrypt is never reached by an attacker without valid credentials.
func TestIPRateLimit_ThrottlesUnauthenticatedRequests(t *testing.T) {
	h, _, _, _ := setupTestHandler(t)
	h.rateLimiter = newRateLimiter(RateLimiterConfig{Rate: 1, Burst: 2})
	h.ipRateLimiter = newRateLimiter(RateLimiterConfig{Rate: 1, Burst: 2})

	var last int
	for i := range 5 {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "203.0.113.7:1234"
		req.Header.Set("Authorization", "Bearer bogus:credentials")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		last = w.Code
		if i < 2 && last == http.StatusTooManyRequests {
			t.Fatalf("request %d throttled before burst was exhausted", i)
		}
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("want 429 once the IP burst is exhausted, got %d", last)
	}
}

// Authenticated traffic is limited per token; the IP bucket must not throttle a
// legitimate client below its configured rate.
func TestIPRateLimit_AuthenticatedRequestsPassWithinBudget(t *testing.T) {
	h, _, tok, secret := setupTestHandler(t)
	h.rateLimiter = newRateLimiter(RateLimiterConfig{Rate: 100, Burst: 200})
	h.ipRateLimiter = newRateLimiter(RateLimiterConfig{Rate: 100, Burst: 200})

	for i := range 10 {
		req := httptest.NewRequest(http.MethodHead, "/no-such-bucket", nil)
		req.RemoteAddr = "203.0.113.8:1234"
		req.Header.Set("Authorization", authHeader(tok, secret))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d unexpectedly rate limited", i)
		}
	}
}

// --- parseRange -------------------------------------------------------------

// A zero-byte object has no satisfiable range: every form must be rejected so
// the caller answers 416 instead of emitting a bogus Content-Range / length.
func TestParseRange_EmptyObject(t *testing.T) {
	for _, hdr := range []string{"bytes=0-", "bytes=0-0", "bytes=-1", "bytes=-500", "bytes=1-2"} {
		start, end, ok := parseRange(hdr, 0)
		if ok {
			t.Errorf("parseRange(%q, 0) = (%d, %d, true), want not-satisfiable", hdr, start, end)
		}
		if length := end - start + 1; ok && length <= 0 {
			t.Errorf("parseRange(%q, 0) produced non-positive length %d", hdr, length)
		}
	}
}

func TestParseRange_NonEmptyObject(t *testing.T) {
	tests := []struct {
		hdr        string
		total      int64
		start, end int64
		ok         bool
	}{
		{"bytes=0-", 10, 0, 9, true},
		{"bytes=0-0", 10, 0, 0, true},
		{"bytes=5-", 10, 5, 9, true},
		{"bytes=-3", 10, 7, 9, true},
		{"bytes=-99", 10, 0, 9, true},
		{"bytes=2-99", 10, 2, 9, true},
		{"bytes=10-", 10, 0, 0, false}, // start == totalSize
		{"bytes=5-4", 10, 0, 0, false}, // end < start
		{"bytes=0-1,3-4", 10, 0, 0, false},
		{"chars=0-1", 10, 0, 0, false},
	}
	for _, tc := range tests {
		start, end, ok := parseRange(tc.hdr, tc.total)
		if ok != tc.ok || start != tc.start || end != tc.end {
			t.Errorf("parseRange(%q, %d) = (%d, %d, %v), want (%d, %d, %v)",
				tc.hdr, tc.total, start, end, ok, tc.start, tc.end, tc.ok)
		}
	}
}

// ── P2 Audit Tests (Object, Copy, Auth) ────────────────────────────────────

func TestPutObject_EarlyContentLengthRejection(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	h.SetMaxObjectSize(10)
	b := createBucketForTest(t, db, tok.AccountID, "early-limit-bkt")

	body := &trackingReader{data: strings.Repeat("x", 11)}
	req := httptest.NewRequest(http.MethodPut, "/early-limit-bkt/big.bin", body)
	req.ContentLength = 11
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), s3ErrEntityTooLarge) {
		t.Fatalf("want 400 EntityTooLarge, got %d: %s", w.Code, w.Body.String())
	}
	if body.called {
		t.Fatal("PutObject read request body despite Content-Length exceeding MaxObjectSize")
	}
	if _, err := db.GetObjectMeta(b.ID, "big.bin"); !errors.Is(err, meta.ErrObjectNotFound) {
		t.Fatalf("oversized object should not be in DB, got err=%v", err)
	}

	// Exact limit still succeeds.
	okReq := httptest.NewRequest(http.MethodPut, "/early-limit-bkt/ok.bin", strings.NewReader("0123456789"))
	okReq.Header.Set("Authorization", authHeader(tok, secret))
	okW := httptest.NewRecorder()
	h.ServeHTTP(okW, okReq)
	if okW.Code != http.StatusOK {
		t.Fatalf("exact limit want 200, got %d: %s", okW.Code, okW.Body.String())
	}
}

func TestGetObject_MissingPhysicalFileReturns404(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	b := createBucketForTest(t, db, tok.AccountID, "enoent-bkt")
	putObjectForTest(t, h, tok, secret, "enoent-bkt", "vanished.txt", "hello")

	obj, err := db.GetObjectMeta(b.ID, "vanished.txt")
	if err != nil {
		t.Fatalf("get object meta: %v", err)
	}
	if err := h.store.DeleteObject(obj.LocationRef); err != nil {
		t.Fatalf("delete backing file: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/enoent-bkt/vanished.txt", nil)
	req.Header.Set("Authorization", authHeader(tok, secret))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), S3ErrNoSuchKey) {
		t.Fatalf("want 404 NoSuchKey, got %d: %s", w.Code, w.Body.String())
	}
}

func TestGetObject_ConcurrentOverwriteRetriesENOENT(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "race-bkt")
	putObjectForTest(t, h, tok, secret, "race-bkt", "key.txt", "initial")

	const workers = 4
	const iters = 25
	var wg sync.WaitGroup
	errs := make(chan error, workers*iters)

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range iters {
			req := httptest.NewRequest(http.MethodPut, "/race-bkt/key.txt", strings.NewReader(fmt.Sprintf("val-%d", i)))
			req.Header.Set("Authorization", authHeader(tok, secret))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				errs <- fmt.Errorf("put %d failed: %d %s", i, w.Code, w.Body.String())
			}
		}
	}()

	for range workers - 1 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iters {
				req := httptest.NewRequest(http.MethodGet, "/race-bkt/key.txt", nil)
				req.Header.Set("Authorization", authHeader(tok, secret))
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != http.StatusOK && w.Code != http.StatusNotFound {
					errs <- fmt.Errorf("get failed with unexpected status: %d %s", w.Code, w.Body.String())
				}
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

type failingAfterWriter struct {
	header http.Header
	code   int
	limit  int
	wrote  int
}

func (f *failingAfterWriter) Header() http.Header {
	if f.header == nil {
		f.header = make(http.Header)
	}
	return f.header
}

func (f *failingAfterWriter) WriteHeader(statusCode int) {
	f.code = statusCode
}

func (f *failingAfterWriter) Write(p []byte) (int, error) {
	rem := f.limit - f.wrote
	if rem <= 0 {
		return 0, errors.New("client disconnected")
	}
	if len(p) <= rem {
		f.wrote += len(p)
		return len(p), nil
	}
	f.wrote += rem
	return rem, errors.New("client disconnected")
}

func TestObjectMetrics_HeadPostAuthAndBytesDownloadedPostCopy(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "metrics-bkt")
	putObjectForTest(t, h, tok, secret, "metrics-bkt", "data.txt", "0123456789")

	// Unauthenticated HEAD must not increment HeadObjectTotal.
	unauthReq := httptest.NewRequest(http.MethodHead, "/metrics-bkt/data.txt", nil)
	unauthW := httptest.NewRecorder()
	h.ServeHTTP(unauthW, unauthReq)
	if unauthW.Code != http.StatusForbidden {
		t.Fatalf("unauth HEAD want 403, got %d", unauthW.Code)
	}
	if got := h.metrics.HeadObjectTotal.Load(); got != 0 {
		t.Fatalf("HeadObjectTotal after failed auth = %d, want 0", got)
	}

	// Authorized HEAD increments HeadObjectTotal.
	headReq := httptest.NewRequest(http.MethodHead, "/metrics-bkt/data.txt", nil)
	headReq.Header.Set("Authorization", authHeader(tok, secret))
	headW := httptest.NewRecorder()
	h.ServeHTTP(headW, headReq)
	if headW.Code != http.StatusOK {
		t.Fatalf("auth HEAD want 200, got %d", headW.Code)
	}
	if got := h.metrics.HeadObjectTotal.Load(); got != 1 {
		t.Fatalf("HeadObjectTotal after auth = %d, want 1", got)
	}

	// Truncated GET write counts only the 3 bytes actually written, not all 10.
	fw := &failingAfterWriter{limit: 3}
	getReq := httptest.NewRequest(http.MethodGet, "/metrics-bkt/data.txt", nil)
	getReq.Header.Set("Authorization", authHeader(tok, secret))
	h.ServeHTTP(fw, getReq)
	if got := h.metrics.BytesDownloaded.Load(); got != 3 {
		t.Fatalf("BytesDownloaded after 3-byte failure = %d, want 3", got)
	}

	// Truncated Range GET counts only the 2 bytes written out of the 5-byte range.
	fwRange := &failingAfterWriter{limit: 2}
	rangeReq := httptest.NewRequest(http.MethodGet, "/metrics-bkt/data.txt", nil)
	rangeReq.Header.Set("Authorization", authHeader(tok, secret))
	rangeReq.Header.Set("Range", "bytes=0-4")
	h.ServeHTTP(fwRange, rangeReq)
	if got := h.metrics.BytesDownloaded.Load(); got != 5 {
		t.Fatalf("BytesDownloaded after 2-byte range failure = %d, want 5", got)
	}
}

func TestCopyObject_MetadataDirective(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "cp-src")
	dst := createBucketForTest(t, db, tok.AccountID, "cp-dst")

	putReq := httptest.NewRequest(http.MethodPut, "/cp-src/orig.txt", strings.NewReader("payload"))
	putReq.Header.Set("Authorization", authHeader(tok, secret))
	putReq.Header.Set("Content-Type", "text/plain")
	putReq.Header.Set("x-amz-meta-author", "alice")
	putReq.Header.Set("x-amz-meta-keep", "yes")
	putW := httptest.NewRecorder()
	h.ServeHTTP(putW, putReq)
	if putW.Code != http.StatusOK {
		t.Fatalf("put source: %d %s", putW.Code, putW.Body.String())
	}

	// Case-insensitive COPY preserves source metadata.
	copyReq := httptest.NewRequest(http.MethodPut, "/cp-dst/copied.txt", nil)
	copyReq.Header.Set("Authorization", authHeader(tok, secret))
	copyReq.Header.Set("x-amz-copy-source", "/cp-src/orig.txt")
	copyReq.Header.Set("x-amz-metadata-directive", "copy")
	copyReq.Header.Set("Content-Type", "application/octet-stream")
	copyReq.Header.Set("x-amz-meta-new", "ignored")
	copyW := httptest.NewRecorder()
	h.ServeHTTP(copyW, copyReq)
	if copyW.Code != http.StatusOK {
		t.Fatalf("copy directive want 200, got %d: %s", copyW.Code, copyW.Body.String())
	}
	copiedObj, err := db.GetObjectMeta(dst.ID, "copied.txt")
	if err != nil {
		t.Fatalf("get copied meta: %v", err)
	}
	if copiedObj.ContentType != "text/plain" || copiedObj.MetadataHeaders["x-amz-meta-author"] != "alice" || copiedObj.MetadataHeaders["x-amz-meta-keep"] != "yes" {
		t.Fatalf("COPY did not preserve source metadata: ct=%q meta=%v", copiedObj.ContentType, copiedObj.MetadataHeaders)
	}
	if _, exists := copiedObj.MetadataHeaders["x-amz-meta-new"]; exists {
		t.Fatalf("COPY leaked new metadata header: %v", copiedObj.MetadataHeaders)
	}

	// REPLACE overrides Content-Type and replaces user metadata with sanitized headers.
	repReq := httptest.NewRequest(http.MethodPut, "/cp-dst/replaced.txt", nil)
	repReq.Header.Set("Authorization", authHeader(tok, secret))
	repReq.Header.Set("x-amz-copy-source", "/cp-src/orig.txt")
	repReq.Header.Set("x-amz-metadata-directive", "replace")
	repReq.Header.Set("Content-Type", "application/json")
	repReq.Header.Set("x-amz-meta-author", "bob")
	repReq.Header.Set("x-amz-meta-clean", "val\r\nX-Evil: 1")
	repW := httptest.NewRecorder()
	h.ServeHTTP(repW, repReq)
	if repW.Code != http.StatusOK {
		t.Fatalf("REPLACE want 200, got %d: %s", repW.Code, repW.Body.String())
	}
	repObj, err := db.GetObjectMeta(dst.ID, "replaced.txt")
	if err != nil {
		t.Fatalf("get replaced meta: %v", err)
	}
	if repObj.ContentType != "application/json" {
		t.Fatalf("REPLACE ContentType = %q, want application/json", repObj.ContentType)
	}
	if repObj.MetadataHeaders["x-amz-meta-author"] != "bob" || repObj.MetadataHeaders["x-amz-meta-clean"] != "valX-Evil: 1" {
		t.Fatalf("REPLACE MetadataHeaders = %v", repObj.MetadataHeaders)
	}
	if _, exists := repObj.MetadataHeaders["x-amz-meta-keep"]; exists {
		t.Fatalf("REPLACE retained old x-amz-meta-keep: %v", repObj.MetadataHeaders)
	}

	// Invalid directive returns 400 InvalidArgument without copying.
	badReq := httptest.NewRequest(http.MethodPut, "/cp-dst/bad.txt", nil)
	badReq.Header.Set("Authorization", authHeader(tok, secret))
	badReq.Header.Set("x-amz-copy-source", "/cp-src/orig.txt")
	badReq.Header.Set("x-amz-metadata-directive", "MERGE")
	badW := httptest.NewRecorder()
	h.ServeHTTP(badW, badReq)
	if badW.Code != http.StatusBadRequest || !strings.Contains(badW.Body.String(), S3ErrInvalidArgument) {
		t.Fatalf("invalid directive want 400 InvalidArgument, got %d: %s", badW.Code, badW.Body.String())
	}
	if _, err := db.GetObjectMeta(dst.ID, "bad.txt"); !errors.Is(err, meta.ErrObjectNotFound) {
		t.Fatalf("invalid directive created destination object, err=%v", err)
	}
}

func signSigV4HeaderRequest(t *testing.T, r *http.Request, accessKey, secret, payloadHash string, now time.Time) {
	t.Helper()
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	r.Host = "jay.test"
	r.Header.Set("Host", r.Host)
	r.Header.Set("X-Amz-Date", amzDate)
	r.Header.Set("x-amz-content-sha256", payloadHash)

	canonHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", r.Host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonReq := fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s",
		r.Method, r.URL.EscapedPath(), r.URL.RawQuery, canonHeaders, signedHeaders, payloadHash)
	scope := dateStamp + "/us-east-1/s3/aws4_request"
	canonSum := sha256.Sum256([]byte(canonReq))
	strToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(canonSum[:])

	hmacSHA := func(key, data []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write(data)
		return m.Sum(nil)
	}
	kDate := hmacSHA([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA(kDate, []byte("us-east-1"))
	kService := hmacSHA(kRegion, []byte("s3"))
	kSigning := hmacSHA(kService, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacSHA(kSigning, []byte(strToSign)))

	r.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, sig))
}

func TestWithAuth_NoSilentAnonymousDowngradeAndPreservesAuthError(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	pub := &meta.Bucket{
		ID:             uuid.New().String(),
		Name:           "pub-auth-bkt",
		OwnerAccountID: tok.AccountID,
		Visibility:     meta.VisibilityPublicRead,
		Status:         "active",
	}
	if err := db.CreateBucket(pub); err != nil {
		t.Fatalf("create public bucket: %v", err)
	}
	putObjectForTest(t, h, tok, secret, "pub-auth-bkt", "hello.txt", "public-secret")

	// Expired token for testing explicit expired credentials.
	expAt := time.Now().Add(-time.Hour)
	expSecret := "exp-secret"
	expTok := &meta.Token{
		TokenID:        "expired-token",
		AccountID:      tok.AccountID,
		Name:           "expired",
		SecretHash:     testHash(t, expSecret),
		SecretKey:      expSecret,
		AllowedActions: meta.AllActions,
		Status:         "active",
		ExpiresAt:      &expAt,
	}
	if err := db.CreateToken(expTok); err != nil {
		t.Fatalf("create expired token: %v", err)
	}

	// Anonymous request (no credentials) on public-read bucket still succeeds.
	anonW := do(t, h, "", http.MethodGet, "/pub-auth-bkt/hello.txt", "")
	if anonW.Code != http.StatusOK || anonW.Body.String() != "public-secret" {
		t.Fatalf("anonymous GET on public-read want 200, got %d: %s", anonW.Code, anonW.Body.String())
	}

	// Failed explicit credentials on public-read bucket MUST NOT degrade to 200
	// and MUST NOT report "Authentication required".
	badSigV4 := httptest.NewRequest(http.MethodGet, "/pub-auth-bkt/hello.txt", nil)
	signSigV4HeaderRequest(t, badSigV4, tok.TokenID, "wrong-secret", "UNSIGNED-PAYLOAD", time.Now())

	badCredCases := []struct {
		name string
		req  *http.Request
	}{
		{
			name: "wrong bearer secret",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/pub-auth-bkt/hello.txt", nil)
				r.Header.Set("Authorization", "Bearer "+tok.TokenID+":wrong")
				return r
			}(),
		},
		{
			name: "unknown token",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/pub-auth-bkt/hello.txt", nil)
				r.Header.Set("Authorization", "Bearer ghost:secret")
				return r
			}(),
		},
		{
			name: "expired token",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/pub-auth-bkt/hello.txt", nil)
				r.Header.Set("Authorization", authHeader(expTok, expSecret))
				return r
			}(),
		},
		{
			name: "invalid SigV4 signature",
			req:  badSigV4,
		},
	}

	for _, tc := range badCredCases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, tc.req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("want 403, got %d: %s", w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), "public-secret") {
				t.Fatal("failed credentials leaked public-read object content")
			}
			if strings.Contains(w.Body.String(), "Authentication required") {
				t.Fatalf("masked auth error with Authentication required: %s", w.Body.String())
			}
		})
	}

	// Direct withAuth + requireAuthBucket on invalid presigned SigV4 on public-read bucket.
	badPresignTarget := presignedTarget(t, presignSpec{
		accessKey: tok.TokenID,
		secret:    "wrong-secret",
		path:      "/pub-auth-bkt/hello.txt",
	})
	presignReq := presignedRequest(t, http.MethodGet, badPresignTarget, "", presignSpec{})
	pw := httptest.NewRecorder()
	h.withAuth(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := h.requireAuthBucket(r, w, meta.ActionObjectGet, "pub-auth-bkt", "hello.txt"); ok {
			w.WriteHeader(http.StatusOK)
		}
	})(pw, presignReq)
	if pw.Code != http.StatusForbidden || strings.Contains(pw.Body.String(), "Authentication required") {
		t.Fatalf("presigned failure via withAuth want 403 real error, got %d: %s", pw.Code, pw.Body.String())
	}

	// Signed payload > 32 MiB returns 400 MaxMessageLengthExceeded, not 403 Authentication required.
	createBucketForTest(t, db, tok.AccountID, "priv-auth-bkt")
	emptyHash := sha256.Sum256(nil)
	oversizedReq := httptest.NewRequest(http.MethodPut, "/priv-auth-bkt/big.bin", nil)
	oversizedReq.ContentLength = (32 << 20) + 1
	signSigV4HeaderRequest(t, oversizedReq, tok.TokenID, secret, hex.EncodeToString(emptyHash[:]), time.Now())

	ow := httptest.NewRecorder()
	h.ServeHTTP(ow, oversizedReq)
	if ow.Code != http.StatusBadRequest || !strings.Contains(ow.Body.String(), s3ErrMaxMessageLengthExceeded) {
		t.Fatalf("oversized signed payload want 400 MaxMessageLengthExceeded, got %d: %s", ow.Code, ow.Body.String())
	}
}
