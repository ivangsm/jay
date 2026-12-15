package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ivangsm/jay/meta"
	"github.com/ivangsm/jay/store"
)

type failIfReadBody struct {
	readCalled atomic.Bool
}

func (b *failIfReadBody) Read(_ []byte) (int, error) {
	b.readCalled.Store(true)
	return 0, errors.New("unexpected body read")
}

func (b *failIfReadBody) Close() error { return nil }

func TestMultipartPreservesUserMetadataHeaders(t *testing.T) {
	env := setupMultipartHTTPEnv(t)
	env.createBucket(t, "meta-mp-bkt")

	req := httptest.NewRequest(http.MethodPost, "/meta-mp-bkt/doc.txt?uploads", nil)
	req.Header.Set("Authorization", "Bearer "+env.token.TokenID+":"+env.secret)
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("x-amz-meta-author", "alice")
	req.Header.Set("X-Amz-Meta-Tag", "v1\r\nX-Injected: bad")
	req.Header.Set("X-Custom-Ignored", "nope")
	w := httptest.NewRecorder()
	env.handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("initiate multipart: want 200, got %d: %s", w.Code, w.Body.String())
	}
	var initRes InitiateMultipartUploadResult
	if err := xml.Unmarshal(w.Body.Bytes(), &initRes); err != nil {
		t.Fatalf("unmarshal initiate: %v", err)
	}

	upload, err := env.db.GetMultipartUpload(initRes.UploadID)
	if err != nil {
		t.Fatalf("GetMultipartUpload: %v", err)
	}
	if upload.MetadataHeaders["x-amz-meta-author"] != "alice" || upload.MetadataHeaders["x-amz-meta-tag"] != "v1X-Injected: bad" {
		t.Fatalf("unexpected upload MetadataHeaders: %+v", upload.MetadataHeaders)
	}
	if _, exists := upload.MetadataHeaders["x-custom-ignored"]; exists {
		t.Fatalf("non-meta header leaked into MetadataHeaders: %+v", upload.MetadataHeaders)
	}

	wp := env.serve(http.MethodPut, "/meta-mp-bkt/doc.txt?uploadId="+initRes.UploadID+"&partNumber=1", []byte("hello"))
	if wp.Code != http.StatusOK {
		t.Fatalf("upload part: want 200, got %d: %s", wp.Code, wp.Body.String())
	}

	completeXML := []byte(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>` + wp.Header().Get("ETag") + `</ETag></Part></CompleteMultipartUpload>`)
	wc := env.serve(http.MethodPost, "/meta-mp-bkt/doc.txt?uploadId="+initRes.UploadID, completeXML)
	if wc.Code != http.StatusOK {
		t.Fatalf("complete multipart: want 200, got %d: %s", wc.Code, wc.Body.String())
	}

	for _, method := range []string{http.MethodHead, http.MethodGet} {
		wg := env.serve(method, "/meta-mp-bkt/doc.txt", nil)
		if wg.Code != http.StatusOK {
			t.Fatalf("%s want 200, got %d: %s", method, wg.Code, wg.Body.String())
		}
		if got := wg.Header().Get("x-amz-meta-author"); got != "alice" {
			t.Fatalf("%s x-amz-meta-author = %q, want %q", method, got, "alice")
		}
		if got := wg.Header().Get("x-amz-meta-tag"); got != "v1X-Injected: bad" {
			t.Fatalf("%s x-amz-meta-tag = %q, want %q", method, got, "v1X-Injected: bad")
		}
		if wg.Header().Get("X-Injected") != "" {
			t.Fatalf("%s injected header present: %v", method, wg.Header())
		}
	}
}

func TestMultipartUploadPartCopyReturnsNotImplemented(t *testing.T) {
	env := setupMultipartHTTPEnv(t)
	bucket := env.createBucket(t, "copy-bkt")
	upload := env.createUpload(t, bucket, "dst.bin")

	body := &failIfReadBody{}
	req := httptest.NewRequest(http.MethodPut, "/copy-bkt/dst.bin?uploadId="+upload.UploadID+"&partNumber=1", body)
	req.Header.Set("Authorization", "Bearer "+env.token.TokenID+":"+env.secret)
	req.Header.Set("X-Amz-Copy-Source", "/copy-bkt/src.bin")
	w := httptest.NewRecorder()
	env.handler.ServeHTTP(w, req)

	if w.Code != http.StatusNotImplemented {
		t.Fatalf("want 501 NotImplemented, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), S3ErrNotImplemented) {
		t.Fatalf("want %s error code, got %s", S3ErrNotImplemented, w.Body.String())
	}
	if body.readCalled.Load() {
		t.Fatal("UploadPartCopy should not read request body")
	}

	got, err := env.db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get upload: %v", err)
	}
	if len(got.Parts) != 0 {
		t.Fatalf("UploadPartCopy must not register parts, got %d", len(got.Parts))
	}
}

func TestMultipartUploadPartRejectsContentLengthEarlyAndEmitsChecksum(t *testing.T) {
	env := setupMultipartHTTPEnv(t)
	env.handler.SetMaxObjectSize(8)
	bucket := env.createBucket(t, "size-bkt")
	upload := env.createUpload(t, bucket, "part.bin")

	body := &failIfReadBody{}
	req := httptest.NewRequest(http.MethodPut, "/size-bkt/part.bin?uploadId="+upload.UploadID+"&partNumber=1", body)
	req.ContentLength = 9
	req.Header.Set("Authorization", "Bearer "+env.token.TokenID+":"+env.secret)
	w := httptest.NewRecorder()
	env.handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400 EntityTooLarge, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), s3ErrEntityTooLarge) {
		t.Fatalf("want %s, got %s", s3ErrEntityTooLarge, w.Body.String())
	}
	if body.readCalled.Load() {
		t.Fatal("oversized Content-Length should be rejected before reading body")
	}

	// Valid part within limit emits x-amz-checksum-sha256.
	payload := []byte("12345678")
	w = env.serve(http.MethodPut, "/size-bkt/part.bin?uploadId="+upload.UploadID+"&partNumber=1", payload)
	if w.Code != http.StatusOK {
		t.Fatalf("valid part: want 200, got %d: %s", w.Code, w.Body.String())
	}
	sum := sha256.Sum256(payload)
	wantB64 := base64.StdEncoding.EncodeToString(sum[:])
	if got := w.Header().Get(checksumHeader); got != wantB64 {
		t.Fatalf("checksum header = %q, want %q", got, wantB64)
	}
}

func TestMultipartUploadPartConcurrentRetryAndReplacementCleanup(t *testing.T) {
	env := setupMultipartHTTPEnv(t)
	bucket := env.createBucket(t, "retry-bkt")
	upload := env.createUpload(t, bucket, "retry.bin")

	// Sequential replacement cleans up old versioned part file on disk.
	firstPayload := []byte("first-attempt-bytes")
	w1 := env.serve(http.MethodPut, "/retry-bkt/retry.bin?uploadId="+upload.UploadID+"&partNumber=1", firstPayload)
	if w1.Code != http.StatusOK {
		t.Fatalf("first part upload: got %d: %s", w1.Code, w1.Body.String())
	}
	u1, err := env.db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get upload 1: %v", err)
	}
	if len(u1.Parts) != 1 || u1.Parts[0].Token == "" {
		t.Fatalf("expected 1 versioned part with token, got %+v", u1.Parts)
	}
	firstToken := u1.Parts[0].Token
	firstLoc, err := store.PartPathVersioned(upload.UploadID, 1, firstToken)
	if err != nil {
		t.Fatalf("PartPathVersioned: %v", err)
	}
	firstAbs, err := env.store.SafePath(firstLoc)
	if err != nil {
		t.Fatalf("SafePath: %v", err)
	}
	if _, err := os.Stat(firstAbs); err != nil {
		t.Fatalf("expected first part file at %s: %v", firstAbs, err)
	}

	secondPayload := []byte("second-attempt-bytes-longer")
	w2 := env.serve(http.MethodPut, "/retry-bkt/retry.bin?uploadId="+upload.UploadID+"&partNumber=1", secondPayload)
	if w2.Code != http.StatusOK {
		t.Fatalf("second part upload: got %d: %s", w2.Code, w2.Body.String())
	}
	if _, err := os.Stat(firstAbs); !os.IsNotExist(err) {
		t.Fatalf("replaced part file %s should be removed from disk, stat err=%v", firstAbs, err)
	}

	// Concurrent retries of the same partNumber must not race or leave corrupt/truncated bytes.
	const workers = 6
	payloads := make([][]byte, workers)
	for i := range workers {
		payloads[i] = bytes.Repeat([]byte{byte('A' + i)}, 4096+i*17)
	}

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			w := env.serve(http.MethodPut, "/retry-bkt/retry.bin?uploadId="+upload.UploadID+"&partNumber=1", payloads[idx])
			if w.Code != http.StatusOK {
				errs <- fmt.Errorf("worker %d status %d: %s", idx, w.Code, w.Body.String())
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	uFinal, err := env.db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get upload final: %v", err)
	}
	if len(uFinal.Parts) != 1 || uFinal.Parts[0].Token == "" {
		t.Fatalf("expected single part after concurrent retries, got %+v", uFinal.Parts)
	}
	completeXML := []byte(fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%q</ETag></Part></CompleteMultipartUpload>`, uFinal.Parts[0].ETag))
	wc := env.serve(http.MethodPost, "/retry-bkt/retry.bin?uploadId="+upload.UploadID, completeXML)
	if wc.Code != http.StatusOK {
		t.Fatalf("complete after concurrent part retries: got %d: %s", wc.Code, wc.Body.String())
	}

	// Verify assembled object matches whichever worker won, with no byte mixing.
	wgGet := env.serve(http.MethodGet, "/retry-bkt/retry.bin", nil)
	if wgGet.Code != http.StatusOK {
		t.Fatalf("get object: got %d: %s", wgGet.Code, wgGet.Body.String())
	}
	matched := false
	for _, p := range payloads {
		if bytes.Equal(wgGet.Body.Bytes(), p) {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatalf("assembled object length %d did not match any concurrent attempt payload cleanly", wgGet.Body.Len())
	}

	// Ensure no stray part files remain in upload dir.
	partDir := filepath.Join(env.store.DataDir(), "multipart", upload.UploadID)
	if _, err := os.Stat(partDir); !os.IsNotExist(err) {
		t.Fatalf("upload part dir %s should be cleaned up, err=%v", partDir, err)
	}
}

func TestMultipartCompleteConcurrentOnlyOneWins(t *testing.T) {
	env := setupMultipartHTTPEnv(t)
	bucket := env.createBucket(t, "race-bkt")
	upload := env.createUpload(t, bucket, "race.bin")

	payload := bytes.Repeat([]byte("z"), 64*1024)
	wp := env.serve(http.MethodPut, "/race-bkt/race.bin?uploadId="+upload.UploadID+"&partNumber=1", payload)
	if wp.Code != http.StatusOK {
		t.Fatalf("upload part: got %d: %s", wp.Code, wp.Body.String())
	}

	completeXML := []byte(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>` + wp.Header().Get("ETag") + `</ETag></Part></CompleteMultipartUpload>`)

	const callers = 5
	start := make(chan struct{})
	codes := make(chan int, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			w := env.serve(http.MethodPost, "/race-bkt/race.bin?uploadId="+upload.UploadID, completeXML)
			codes <- w.Code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)

	var okCount, rejectedCount int
	for code := range codes {
		switch code {
		case http.StatusOK:
			okCount++
		case http.StatusConflict, http.StatusNotFound:
			rejectedCount++
		default:
			t.Fatalf("unexpected status code in concurrent complete: %d", code)
		}
	}
	if okCount != 1 {
		t.Fatalf("expected exactly 1 winning CompleteMultipartUpload, got %d (rejected=%d)", okCount, rejectedCount)
	}
	if rejectedCount != callers-1 {
		t.Fatalf("expected %d rejected concurrent calls, got %d", callers-1, rejectedCount)
	}

	if got := env.handler.metrics.PutObjectTotal.Load(); got != 1 {
		t.Fatalf("PutObjectTotal = %d, want 1", got)
	}
	if got := env.handler.metrics.BytesUploaded.Load(); got != int64(len(payload)) {
		t.Fatalf("BytesUploaded = %d, want %d", got, len(payload))
	}
}

func TestMultipartCompleteRejectsOversizedXMLBody(t *testing.T) {
	env := setupMultipartHTTPEnv(t)
	bucket := env.createBucket(t, "xml-bkt")
	upload := env.createUpload(t, bucket, "xml.bin")

	oversized := bytes.Repeat([]byte(" "), maxCompleteXMLBody+10)

	// 1. With known Content-Length > 4 MiB.
	req := httptest.NewRequest(http.MethodPost, "/xml-bkt/xml.bin?uploadId="+upload.UploadID, bytes.NewReader(oversized))
	req.Header.Set("Authorization", "Bearer "+env.token.TokenID+":"+env.secret)
	w := httptest.NewRecorder()
	env.handler.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("known oversized XML: want 400, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), s3ErrMalformedXML) {
		t.Fatalf("want %s, got %s", s3ErrMalformedXML, w.Body.String())
	}

	// 2. With unknown Content-Length (-1) exceeding 4 MiB.
	req2 := httptest.NewRequest(http.MethodPost, "/xml-bkt/xml.bin?uploadId="+upload.UploadID, bytes.NewReader(oversized))
	req2.ContentLength = -1
	req2.Header.Set("Authorization", "Bearer "+env.token.TokenID+":"+env.secret)
	w2 := httptest.NewRecorder()
	env.handler.ServeHTTP(w2, req2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("unknown-CL oversized XML: want 400, got %d: %s", w2.Code, w2.Body.String())
	}
	if !strings.Contains(w2.Body.String(), s3ErrMalformedXML) {
		t.Fatalf("want %s, got %s", s3ErrMalformedXML, w2.Body.String())
	}
}

func TestMultipartCompleteRejectsAssembledSizeExceedingMaxObjectSize(t *testing.T) {
	env := setupMultipartHTTPEnv(t)
	env.handler.SetMaxObjectSize(10)
	bucket := env.createBucket(t, "maxobj-bkt")
	upload := env.createUpload(t, bucket, "big.bin")

	// Each part is 6 bytes (<= 10), but combined they are 12 bytes (> 10).
	w1 := env.serve(http.MethodPut, "/maxobj-bkt/big.bin?uploadId="+upload.UploadID+"&partNumber=1", []byte("123456"))
	if w1.Code != http.StatusOK {
		t.Fatalf("part 1: got %d: %s", w1.Code, w1.Body.String())
	}
	w2 := env.serve(http.MethodPut, "/maxobj-bkt/big.bin?uploadId="+upload.UploadID+"&partNumber=2", []byte("abcdef"))
	if w2.Code != http.StatusOK {
		t.Fatalf("part 2: got %d: %s", w2.Code, w2.Body.String())
	}

	completeXML := []byte(`<CompleteMultipartUpload>` +
		`<Part><PartNumber>1</PartNumber><ETag>` + w1.Header().Get("ETag") + `</ETag></Part>` +
		`<Part><PartNumber>2</PartNumber><ETag>` + w2.Header().Get("ETag") + `</ETag></Part>` +
		`</CompleteMultipartUpload>`)
	wc := env.serve(http.MethodPost, "/maxobj-bkt/big.bin?uploadId="+upload.UploadID, completeXML)
	if wc.Code != http.StatusBadRequest {
		t.Fatalf("want 400 EntityTooLarge, got %d: %s", wc.Code, wc.Body.String())
	}
	if !strings.Contains(wc.Body.String(), s3ErrEntityTooLarge) {
		t.Fatalf("want %s, got %s", s3ErrEntityTooLarge, wc.Body.String())
	}

	// Upload must revert from completing back to initiated so subset completion can still succeed.
	gotUpload, err := env.db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get upload: %v", err)
	}
	if gotUpload.State != "initiated" {
		t.Fatalf("upload state after EntityTooLarge = %q, want initiated", gotUpload.State)
	}
	if _, err := env.db.GetObjectMeta(bucket.ID, "big.bin"); !errors.Is(err, meta.ErrObjectNotFound) {
		t.Fatalf("oversized assembled object must not be committed, got %v", err)
	}

	// Completing only part 1 (6 bytes <= 10) succeeds and updates metrics.
	subsetXML := []byte(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>` + w1.Header().Get("ETag") + `</ETag></Part></CompleteMultipartUpload>`)
	wc2 := env.serve(http.MethodPost, "/maxobj-bkt/big.bin?uploadId="+upload.UploadID, subsetXML)
	if wc2.Code != http.StatusOK {
		t.Fatalf("subset complete: want 200, got %d: %s", wc2.Code, wc2.Body.String())
	}
	var res CompleteMultipartUploadResult
	if err := xml.Unmarshal(wc2.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal complete xml: %v", err)
	}
	if env.handler.metrics.PutObjectTotal.Load() != 1 || env.handler.metrics.BytesUploaded.Load() != 6 {
		t.Fatalf("metrics mismatch: PutObjectTotal=%d BytesUploaded=%d",
			env.handler.metrics.PutObjectTotal.Load(), env.handler.metrics.BytesUploaded.Load())
	}
}
