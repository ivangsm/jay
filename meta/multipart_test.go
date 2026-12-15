package meta

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"path/filepath"
	"testing"
	"time"
	"uuid"

	"github.com/ivangsm/jay/internal/jsonx"
	bolt "go.etcd.io/bbolt"
)

func openMultipartTestDB(t *testing.T) *DB {
	t.Helper()
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	db.SetSigningSecret("test-signing-secret-at-least-32-chars!!")
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestCreateMultipartUpload_PersistsAndRetrievable(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:    uuid.New().String(),
		BucketID:    uuid.New().String(),
		ObjectKey:   "photos/sunset.jpg",
		ContentType: "image/jpeg",
		InitiatedBy: "token-abc",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	got, err := db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("GetMultipartUpload: %v", err)
	}
	if got.UploadID != upload.UploadID {
		t.Fatalf("upload id mismatch: want %s, got %s", upload.UploadID, got.UploadID)
	}
	if got.BucketID != upload.BucketID {
		t.Fatalf("bucket id mismatch: want %s, got %s", upload.BucketID, got.BucketID)
	}
	if got.ObjectKey != upload.ObjectKey {
		t.Fatalf("object key mismatch: want %s, got %s", upload.ObjectKey, got.ObjectKey)
	}
	if got.State != "initiated" {
		t.Fatalf("expected state=initiated, got %s", got.State)
	}
	if got.CreatedAt.IsZero() {
		t.Fatalf("expected CreatedAt to be set")
	}
}

func TestCreateMultipartUpload_DefaultsSetCorrectly(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "file.bin",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if upload.State != "initiated" {
		t.Fatalf("want State=initiated, got %s", upload.State)
	}
	if upload.CreatedAt.IsZero() {
		t.Fatalf("want CreatedAt set, got zero")
	}
}

func TestCreateMultipartUpload_ExplicitCreatedAt(t *testing.T) {
	db := openMultipartTestDB(t)
	ts := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "file.bin",
		CreatedAt: ts,
		State:     "initiated",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	got, err := db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("GetMultipartUpload: %v", err)
	}
	if !got.CreatedAt.Equal(ts) {
		t.Fatalf("want CreatedAt=%v, got %v", ts, got.CreatedAt)
	}
}

func TestGetMultipartUpload_NotFound(t *testing.T) {
	db := openMultipartTestDB(t)
	_, err := db.GetMultipartUpload("nonexistent-upload-id")
	if !errors.Is(err, ErrUploadNotFound) {
		t.Fatalf("want ErrUploadNotFound, got %v", err)
	}
}

func TestGetMultipartUpload_NoBucketInitialised(t *testing.T) {
	db := openMultipartTestDB(t)
	_, err := db.GetMultipartUpload("some-id")
	if !errors.Is(err, ErrUploadNotFound) {
		t.Fatalf("want ErrUploadNotFound when multipart bucket absent, got %v", err)
	}
}

func TestAddMultipartPart_AppendsPart(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "data.bin",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	part := MultipartPart{PartNumber: 1, Size: 1024, ETag: "abc123"}
	if err := db.AddMultipartPart(upload.UploadID, part); err != nil {
		t.Fatalf("AddMultipartPart: %v", err)
	}
	got, err := db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("GetMultipartUpload: %v", err)
	}
	if len(got.Parts) != 1 {
		t.Fatalf("want 1 part, got %d", len(got.Parts))
	}
	if got.Parts[0].PartNumber != 1 || got.Parts[0].Size != 1024 || got.Parts[0].ETag != "abc123" {
		t.Fatalf("unexpected part: %+v", got.Parts[0])
	}
}

func TestAddMultipartPart_ReplacesExistingPart(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "data.bin",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: 1, Size: 512, ETag: "first"}); err != nil {
		t.Fatalf("add first: %v", err)
	}
	if err := db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: 1, Size: 2048, ETag: "second"}); err != nil {
		t.Fatalf("add second (replace): %v", err)
	}
	got, err := db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if len(got.Parts) != 1 {
		t.Fatalf("want 1 part after replace, got %d", len(got.Parts))
	}
	if got.Parts[0].ETag != "second" || got.Parts[0].Size != 2048 {
		t.Fatalf("part not replaced: %+v", got.Parts[0])
	}
}

func TestAddMultipartPart_SortedByPartNumber(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "data.bin",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	for _, pn := range []int{3, 1, 2} {
		if err := db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: pn, Size: int64(pn * 100), ETag: "x"}); err != nil {
			t.Fatalf("add part %d: %v", pn, err)
		}
	}
	got, err := db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if len(got.Parts) != 3 {
		t.Fatalf("want 3 parts, got %d", len(got.Parts))
	}
	for i, p := range got.Parts {
		if p.PartNumber != i+1 {
			t.Fatalf("parts not sorted: index %d has PartNumber %d", i, p.PartNumber)
		}
	}
}

func TestAddMultipartPart_InvalidPartNumber(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "x",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: 0}); !errors.Is(err, ErrInvalidPartNumber) {
		t.Fatalf("PartNumber=0: want ErrInvalidPartNumber, got %v", err)
	}
	if err := db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: MaxMultipartParts + 1}); !errors.Is(err, ErrInvalidPartNumber) {
		t.Fatalf("PartNumber>max: want ErrInvalidPartNumber, got %v", err)
	}
}

func TestAddMultipartPart_UploadNotFound(t *testing.T) {
	db := openMultipartTestDB(t)
	_ = db.CreateMultipartUpload(&MultipartUpload{UploadID: "seed", BucketID: "b", ObjectKey: "k"})
	err := db.AddMultipartPart("nonexistent", MultipartPart{PartNumber: 1})
	if !errors.Is(err, ErrUploadNotFound) {
		t.Fatalf("want ErrUploadNotFound, got %v", err)
	}
}

func TestAddMultipartPart_UploadNotActive(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "x",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := db.AbortMultipartUpload(upload.UploadID); err != nil {
		t.Fatalf("abort: %v", err)
	}
	err := db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: 1})
	if !errors.Is(err, ErrUploadNotActive) {
		t.Fatalf("want ErrUploadNotActive on aborted upload, got %v", err)
	}
}

func TestCompleteMultipartUpload_ReturnsPartsWithoutChangingState(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "archive.tar.gz",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	for _, pn := range []int{1, 2, 3} {
		if err := db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: pn, Size: 500, ETag: "e"}); err != nil {
			t.Fatalf("add part %d: %v", pn, err)
		}
	}
	completed, err := db.CompleteMultipartUpload(upload.UploadID, []int{1, 2, 3})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	if completed.State != "initiated" {
		t.Fatalf("want returned state=initiated, got %s", completed.State)
	}
	if len(completed.Parts) != 3 {
		t.Fatalf("want 3 parts, got %d", len(completed.Parts))
	}

	got, err := db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get after complete: %v", err)
	}
	if got.State != "initiated" {
		t.Fatalf("persisted state: want initiated, got %s", got.State)
	}

	if err := db.MarkMultipartUploadCompleted(upload.UploadID); err != nil {
		t.Fatalf("MarkMultipartUploadCompleted: %v", err)
	}
	got, err = db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get after mark completed: %v", err)
	}
	if got.State != "completed" {
		t.Fatalf("persisted state after mark: want completed, got %s", got.State)
	}
}

func TestCompleteMultipartUpload_SubsetOfParts(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "x",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	for _, pn := range []int{1, 2, 3} {
		_ = db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: pn, Size: 100, ETag: "e"})
	}
	completed, err := db.CompleteMultipartUpload(upload.UploadID, []int{1, 3})
	if err != nil {
		t.Fatalf("complete with subset: %v", err)
	}
	if len(completed.Parts) != 2 {
		t.Fatalf("want 2 parts, got %d", len(completed.Parts))
	}
	if completed.Parts[0].PartNumber != 1 || completed.Parts[1].PartNumber != 3 {
		t.Fatalf("unexpected parts: %+v", completed.Parts)
	}
}

func TestCompleteMultipartUpload_NotFound(t *testing.T) {
	db := openMultipartTestDB(t)
	_ = db.CreateMultipartUpload(&MultipartUpload{UploadID: "seed", BucketID: "b", ObjectKey: "k"})
	_, err := db.CompleteMultipartUpload("nonexistent", []int{1})
	if !errors.Is(err, ErrUploadNotFound) {
		t.Fatalf("want ErrUploadNotFound, got %v", err)
	}
}

func TestCompleteMultipartUpload_NotActive(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "x",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := db.AbortMultipartUpload(upload.UploadID); err != nil {
		t.Fatalf("abort: %v", err)
	}
	_, err := db.CompleteMultipartUpload(upload.UploadID, []int{})
	if !errors.Is(err, ErrUploadNotActive) {
		t.Fatalf("want ErrUploadNotActive, got %v", err)
	}
}

func TestCompleteMultipartUpload_MissingPart(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "x",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	_ = db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: 1, Size: 100, ETag: "e"})
	_, err := db.CompleteMultipartUpload(upload.UploadID, []int{1, 99})
	if err == nil {
		t.Fatalf("expected error for missing part 99, got nil")
	}
}

func TestAbortMultipartUpload_TransitionToAborted(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "x",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	aborted, err := db.AbortMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	if aborted.State != "aborted" {
		t.Fatalf("want state=aborted, got %s", aborted.State)
	}
	got, err := db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get after abort: %v", err)
	}
	if got.State != "aborted" {
		t.Fatalf("persisted state: want aborted, got %s", got.State)
	}
}

func TestAbortMultipartUpload_NotFound(t *testing.T) {
	db := openMultipartTestDB(t)
	_ = db.CreateMultipartUpload(&MultipartUpload{UploadID: "seed", BucketID: "b", ObjectKey: "k"})
	_, err := db.AbortMultipartUpload("nonexistent")
	if !errors.Is(err, ErrUploadNotFound) {
		t.Fatalf("want ErrUploadNotFound, got %v", err)
	}
}

func TestListMultipartUploads_ReturnsInitiatedForBucket(t *testing.T) {
	db := openMultipartTestDB(t)
	bucketID := uuid.New().String()
	otherBucketID := uuid.New().String()

	ids := []string{uuid.New().String(), uuid.New().String(), uuid.New().String()}
	for _, id := range ids {
		if err := db.CreateMultipartUpload(&MultipartUpload{
			UploadID:  id,
			BucketID:  bucketID,
			ObjectKey: "obj-" + id,
		}); err != nil {
			t.Fatalf("create upload %s: %v", id, err)
		}
	}
	// one upload for a different bucket
	if err := db.CreateMultipartUpload(&MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  otherBucketID,
		ObjectKey: "other",
	}); err != nil {
		t.Fatalf("create other bucket upload: %v", err)
	}
	// complete one so it is excluded
	_ = db.AddMultipartPart(ids[0], MultipartPart{PartNumber: 1, Size: 1, ETag: "e"})
	if _, err := db.CompleteMultipartUpload(ids[0], []int{1}); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if err := db.MarkMultipartUploadCompleted(ids[0]); err != nil {
		t.Fatalf("mark completed: %v", err)
	}

	uploads, err := db.ListMultipartUploads(bucketID)
	if err != nil {
		t.Fatalf("ListMultipartUploads: %v", err)
	}
	if len(uploads) != 2 {
		t.Fatalf("want 2 initiated uploads, got %d", len(uploads))
	}
	for _, u := range uploads {
		if u.BucketID != bucketID {
			t.Fatalf("wrong bucket in result: %s", u.BucketID)
		}
		if u.State != "initiated" {
			t.Fatalf("expected initiated, got %s", u.State)
		}
	}
}

func TestListMultipartUploads_EmptyWhenNoBucketBucket(t *testing.T) {
	db := openMultipartTestDB(t)
	uploads, err := db.ListMultipartUploads("some-bucket-id")
	if err != nil {
		t.Fatalf("ListMultipartUploads on fresh DB: %v", err)
	}
	if len(uploads) != 0 {
		t.Fatalf("want 0, got %d", len(uploads))
	}
}

func TestDeleteMultipartUpload_RemovesRecord(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "x",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := db.DeleteMultipartUpload(upload.UploadID); err != nil {
		t.Fatalf("DeleteMultipartUpload: %v", err)
	}
	_, err := db.GetMultipartUpload(upload.UploadID)
	if !errors.Is(err, ErrUploadNotFound) {
		t.Fatalf("want ErrUploadNotFound after delete, got %v", err)
	}
}

func TestCleanupExpiredUploads_RemovesExpiredInitiated(t *testing.T) {
	db := openMultipartTestDB(t)
	old := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "old",
		CreatedAt: time.Now().Add(-2 * time.Hour),
		State:     "initiated",
	}
	recent := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "recent",
		CreatedAt: time.Now(),
		State:     "initiated",
	}
	if err := db.CreateMultipartUpload(old); err != nil {
		t.Fatalf("create old: %v", err)
	}
	if err := db.CreateMultipartUpload(recent); err != nil {
		t.Fatalf("create recent: %v", err)
	}

	expired, err := db.CleanupExpiredUploads(time.Hour)
	if err != nil {
		t.Fatalf("CleanupExpiredUploads: %v", err)
	}
	if len(expired) != 1 {
		t.Fatalf("want 1 expired upload, got %d", len(expired))
	}
	if expired[0].UploadID != old.UploadID {
		t.Fatalf("wrong upload expired: %s", expired[0].UploadID)
	}
	_, err = db.GetMultipartUpload(old.UploadID)
	if !errors.Is(err, ErrUploadNotFound) {
		t.Fatalf("expired upload should be deleted, got %v", err)
	}
	_, err = db.GetMultipartUpload(recent.UploadID)
	if err != nil {
		t.Fatalf("recent upload should remain, got %v", err)
	}
}

func TestCleanupExpiredUploads_RemovesCompletedAndAborted(t *testing.T) {
	db := openMultipartTestDB(t)
	oldTime := time.Now().Add(-2 * time.Hour)
	completed := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "done",
		CreatedAt: oldTime,
		UpdatedAt: oldTime,
		State:     "completed",
		Parts:     []MultipartPart{{PartNumber: 1, Size: 1, ETag: "e"}},
	}
	aborted := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "aborted",
		CreatedAt: oldTime,
		UpdatedAt: oldTime,
		State:     "aborted",
	}
	if err := db.CreateMultipartUpload(completed); err != nil {
		t.Fatalf("create completed: %v", err)
	}
	if err := db.CreateMultipartUpload(aborted); err != nil {
		t.Fatalf("create aborted: %v", err)
	}

	_, err := db.CleanupExpiredUploads(time.Hour)
	if err != nil {
		t.Fatalf("CleanupExpiredUploads: %v", err)
	}
	if _, err := db.GetMultipartUpload(completed.UploadID); !errors.Is(err, ErrUploadNotFound) {
		t.Fatalf("completed old upload should be cleaned up, got %v", err)
	}
	if _, err := db.GetMultipartUpload(aborted.UploadID); !errors.Is(err, ErrUploadNotFound) {
		t.Fatalf("aborted old upload should be cleaned up, got %v", err)
	}
}

func TestAbortMultipartUpload_RejectsCompletedUpload(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "x",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := db.MarkMultipartUploadCompleted(upload.UploadID); err != nil {
		t.Fatalf("mark completed: %v", err)
	}

	if _, err := db.AbortMultipartUpload(upload.UploadID); !errors.Is(err, ErrUploadNotActive) {
		t.Fatalf("want ErrUploadNotActive, got %v", err)
	}

	got, err := db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get after rejected abort: %v", err)
	}
	if got.State != "completed" {
		t.Fatalf("rejected abort must not overwrite state, got %s", got.State)
	}
}

func TestAbortMultipartUpload_RejectsAlreadyAborted(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "x",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := db.AbortMultipartUpload(upload.UploadID); err != nil {
		t.Fatalf("first abort: %v", err)
	}
	if _, err := db.AbortMultipartUpload(upload.UploadID); !errors.Is(err, ErrUploadNotActive) {
		t.Fatalf("second abort: want ErrUploadNotActive, got %v", err)
	}
}

func TestAddMultipartPartReplacing_ReturnsReplacedTokenAndUpdatesUpdatedAt(t *testing.T) {
	db := openMultipartTestDB(t)
	oldTime := time.Now().Add(-2 * time.Hour).UTC()
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "k",
		CreatedAt: oldTime,
		UpdatedAt: oldTime,
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}

	prevTok, replaced, err := db.AddMultipartPartReplacing(upload.UploadID, MultipartPart{
		PartNumber: 1, Size: 10, ETag: "e1", Token: "tok-1", LocationRef: "multipart/u/part-00001-tok-1",
	})
	if err != nil {
		t.Fatalf("first add: %v", err)
	}
	if replaced || prevTok != "" {
		t.Fatalf("first add: replaced=%v prevTok=%q, want false and empty", replaced, prevTok)
	}

	prevTok, replaced, err = db.AddMultipartPartReplacing(upload.UploadID, MultipartPart{
		PartNumber: 1, Size: 20, ETag: "e2", Token: "tok-2", LocationRef: "multipart/u/part-00001-tok-2",
	})
	if err != nil {
		t.Fatalf("replace add: %v", err)
	}
	if !replaced || prevTok != "tok-1" {
		t.Fatalf("replace add: replaced=%v prevTok=%q, want true and tok-1", replaced, prevTok)
	}

	got, err := db.GetMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !got.UpdatedAt.After(oldTime) {
		t.Fatalf("UpdatedAt should advance after AddMultipartPartReplacing: %v <= %v", got.UpdatedAt, oldTime)
	}
	if len(got.Parts) != 1 || got.Parts[0].Token != "tok-2" {
		t.Fatalf("unexpected parts: %+v", got.Parts)
	}
}

func TestBeginAndAbortCompletingMultipartUpload(t *testing.T) {
	db := openMultipartTestDB(t)
	upload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "k",
	}
	if err := db.CreateMultipartUpload(upload); err != nil {
		t.Fatalf("create: %v", err)
	}
	_ = db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: 2, Size: 20, ETag: "e2"})
	_ = db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: 1, Size: 10, ETag: "e1"})

	got, parts, err := db.BeginCompleteMultipartUpload(upload.UploadID)
	if err != nil {
		t.Fatalf("BeginCompleteMultipartUpload: %v", err)
	}
	if got.State != "completing" {
		t.Fatalf("state = %q, want completing", got.State)
	}
	if len(parts) != 2 || parts[0].PartNumber != 1 || parts[1].PartNumber != 2 {
		t.Fatalf("unexpected sorted parts: %+v", parts)
	}

	// Second concurrent BeginCompleteMultipartUpload must fail with ErrUploadNotActive.
	if _, _, err := db.BeginCompleteMultipartUpload(upload.UploadID); !errors.Is(err, ErrUploadNotActive) {
		t.Fatalf("concurrent BeginComplete: want ErrUploadNotActive, got %v", err)
	}
	// Adding a part while completing must also fail.
	if err := db.AddMultipartPart(upload.UploadID, MultipartPart{PartNumber: 3, Size: 30, ETag: "e3"}); !errors.Is(err, ErrUploadNotActive) {
		t.Fatalf("AddMultipartPart while completing: want ErrUploadNotActive, got %v", err)
	}

	// AbortCompletingMultipartUpload reverts back to initiated.
	if err := db.AbortCompletingMultipartUpload(upload.UploadID); err != nil {
		t.Fatalf("AbortCompletingMultipartUpload: %v", err)
	}
	if err := db.AbortCompletingMultipartUpload(upload.UploadID); !errors.Is(err, ErrUploadNotActive) {
		t.Fatalf("AbortCompleting on initiated: want ErrUploadNotActive, got %v", err)
	}

	// Retry BeginCompleteMultipartUpload and mark completed.
	if _, _, err := db.BeginCompleteMultipartUpload(upload.UploadID); err != nil {
		t.Fatalf("retry BeginCompleteMultipartUpload: %v", err)
	}
	if err := db.MarkMultipartUploadCompleted(upload.UploadID); err != nil {
		t.Fatalf("MarkMultipartUploadCompleted from completing: %v", err)
	}
}

func TestCleanupExpiredUploads_UsesUpdatedAtForActiveUploads(t *testing.T) {
	db := openMultipartTestDB(t)
	oldTime := time.Now().Add(-2 * time.Hour).UTC()
	active := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "long-running",
		CreatedAt: oldTime,
		UpdatedAt: oldTime,
		State:     "initiated",
	}
	if err := db.CreateMultipartUpload(active); err != nil {
		t.Fatalf("create: %v", err)
	}
	// Adding a part refreshes UpdatedAt to now, keeping the upload alive past CreatedAt + maxAge.
	if err := db.AddMultipartPart(active.UploadID, MultipartPart{PartNumber: 1, Size: 100, ETag: "e"}); err != nil {
		t.Fatalf("add part: %v", err)
	}

	expired, err := db.CleanupExpiredUploads(time.Hour)
	if err != nil {
		t.Fatalf("CleanupExpiredUploads: %v", err)
	}
	if len(expired) != 0 {
		t.Fatalf("active upload with recent UpdatedAt should not expire, got %d", len(expired))
	}
	if _, err := db.GetMultipartUpload(active.UploadID); err != nil {
		t.Fatalf("active upload should remain: %v", err)
	}
}

func TestMultipartParts_O1SubkeyStorageAndLegacyMigration(t *testing.T) {
	db := openMultipartTestDB(t)
	uploadID := uuid.New().String()
	bucketID := uuid.New().String()

	// Seed a legacy upload record with inline parts directly in bucketMultipart.
	legacyUpload := &MultipartUpload{
		UploadID:  uploadID,
		BucketID:  bucketID,
		ObjectKey: "legacy.bin",
		State:     "initiated",
		CreatedAt: time.Now().Add(-time.Minute).UTC(),
		UpdatedAt: time.Now().Add(-time.Minute).UTC(),
		Parts: []MultipartPart{
			{PartNumber: 1, Size: 100, ETag: "e1", Token: "tok-1"},
			{PartNumber: 2, Size: 200, ETag: "e2", Token: "tok-2"},
		},
	}
	if err := db.CreateMultipartUpload(legacyUpload); err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	// Read paths must return the legacy inline parts seamlessly.
	got, err := db.GetMultipartUpload(uploadID)
	if err != nil || len(got.Parts) != 2 {
		t.Fatalf("GetMultipartUpload legacy: got=%+v err=%v", got, err)
	}
	listed, err := db.ListMultipartUploads(bucketID)
	if err != nil || len(listed) != 1 || len(listed[0].Parts) != 2 {
		t.Fatalf("ListMultipartUploads legacy: listed=%+v err=%v", listed, err)
	}

	// Adding/replacing a part migrates legacy inline parts into multipart_parts
	// and strips inline Parts from the upload record in bucketMultipart.
	replacedTok, replaced, err := db.AddMultipartPartReplacing(uploadID, MultipartPart{
		PartNumber: 2, Size: 250, ETag: "e2-new", Token: "tok-2-new",
	})
	if err != nil {
		t.Fatalf("AddMultipartPartReplacing: %v", err)
	}
	if !replaced || replacedTok != "tok-2" {
		t.Fatalf("replaced=%v replacedTok=%q, want true and tok-2", replaced, replacedTok)
	}

	// Add a brand-new part 3.
	if err := db.AddMultipartPart(uploadID, MultipartPart{
		PartNumber: 3, Size: 300, ETag: "e3", Token: "tok-3",
	}); err != nil {
		t.Fatalf("AddMultipartPart 3: %v", err)
	}

	// Inspect raw bbolt buckets: bucketMultipart record must have no inline Parts,
	// while bucketMultipartParts must hold 3 sub-keys.
	var partKeyCount int
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketMultipart).Get([]byte(uploadID))
		if raw == nil {
			t.Fatal("missing upload record")
		}
		var stored MultipartUpload
		if err := jsonv2.Unmarshal(raw, &stored, jsonx.Wire); err != nil {
			return err
		}
		if len(stored.Parts) != 0 {
			t.Fatalf("expected inline Parts cleared on disk, got %d", len(stored.Parts))
		}
		partsBk := tx.Bucket(bucketMultipartParts)
		if partsBk == nil {
			t.Fatal("multipart_parts bucket missing")
		}
		prefix := []byte(uploadID + "/")
		c := partsBk.Cursor()
		for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			partKeyCount++
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect bbolt: %v", err)
	}
	if partKeyCount != 3 {
		t.Fatalf("part keys in multipart_parts = %d, want 3", partKeyCount)
	}

	// CompleteMultipartUpload and BeginCompleteMultipartUpload reconstruct parts.
	comp, err := db.CompleteMultipartUpload(uploadID, []int{1, 3})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	if len(comp.Parts) != 2 || comp.Parts[0].PartNumber != 1 || comp.Parts[1].PartNumber != 3 {
		t.Fatalf("unexpected CompleteMultipartUpload parts: %+v", comp.Parts)
	}

	begun, parts, err := db.BeginCompleteMultipartUpload(uploadID)
	if err != nil {
		t.Fatalf("BeginCompleteMultipartUpload: %v", err)
	}
	if begun.State != "completing" || len(parts) != 3 || parts[1].Token != "tok-2-new" {
		t.Fatalf("BeginCompleteMultipartUpload: state=%q parts=%+v", begun.State, parts)
	}

	// DeleteMultipartUpload deletes both the upload record and all sub-keys.
	if err := db.DeleteMultipartUpload(uploadID); err != nil {
		t.Fatalf("DeleteMultipartUpload: %v", err)
	}
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		partsBk := tx.Bucket(bucketMultipartParts)
		prefix := []byte(uploadID + "/")
		if k, _ := partsBk.Cursor().Seek(prefix); k != nil && bytes.HasPrefix(k, prefix) {
			t.Fatalf("leftover part key after DeleteMultipartUpload: %s", k)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify delete parts: %v", err)
	}
}

func TestCleanupExpiredUploads_ReadOnlyFastPathAndCleansParts(t *testing.T) {
	db := openMultipartTestDB(t)
	recent := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "recent",
		State:     "initiated",
	}
	if err := db.CreateMultipartUpload(recent); err != nil {
		t.Fatalf("create recent: %v", err)
	}
	if err := db.AddMultipartPart(recent.UploadID, MultipartPart{PartNumber: 1, Size: 10, ETag: "e1"}); err != nil {
		t.Fatalf("add part: %v", err)
	}

	// With no expired uploads, CleanupExpiredUploads must not open a write tx.
	var writeTxBefore, writeTxAfter int
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		writeTxBefore = tx.ID()
		return nil
	}); err != nil {
		t.Fatalf("read writeTxBefore: %v", err)
	}
	readTxBefore := db.bolt.Stats().TxN
	expired, err := db.CleanupExpiredUploads(time.Hour)
	if err != nil {
		t.Fatalf("CleanupExpiredUploads no-op: %v", err)
	}
	if len(expired) != 0 {
		t.Fatalf("expected 0 expired, got %d", len(expired))
	}
	readTxAfter := db.bolt.Stats().TxN
	if readTxAfter-readTxBefore != 1 {
		t.Fatalf("expected 1 read transaction on fast-path: before=%d after=%d", readTxBefore, readTxAfter)
	}
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		writeTxAfter = tx.ID()
		return nil
	}); err != nil {
		t.Fatalf("read writeTxAfter: %v", err)
	}
	if writeTxAfter != writeTxBefore {
		t.Fatalf("expected zero write transactions on fast-path: before=%d after=%d", writeTxBefore, writeTxAfter)
	}

	// Create an expired upload with parts and verify both record and parts are removed.
	oldTime := time.Now().Add(-2 * time.Hour).UTC()
	oldUpload := &MultipartUpload{
		UploadID:  uuid.New().String(),
		BucketID:  uuid.New().String(),
		ObjectKey: "expired",
		CreatedAt: oldTime,
		UpdatedAt: oldTime,
		State:     "initiated",
	}
	if err := db.CreateMultipartUpload(oldUpload); err != nil {
		t.Fatalf("create old: %v", err)
	}
	if err := db.AddMultipartPart(oldUpload.UploadID, MultipartPart{PartNumber: 1, Size: 10, ETag: "e1"}); err != nil {
		t.Fatalf("add old part: %v", err)
	}
	// Backdate UpdatedAt so AddMultipartPart's UpdatedAt refresh doesn't keep it alive.
	if err := db.updateRecord(bucketMultipart, oldUpload.UploadID, ErrUploadNotFound, func(u *MultipartUpload) error {
		u.UpdatedAt = oldTime
		return nil
	}); err != nil {
		t.Fatalf("backdate UpdatedAt: %v", err)
	}

	expired, err = db.CleanupExpiredUploads(time.Hour)
	if err != nil {
		t.Fatalf("CleanupExpiredUploads expired: %v", err)
	}
	if len(expired) != 1 || expired[0].UploadID != oldUpload.UploadID || len(expired[0].Parts) != 1 {
		t.Fatalf("unexpected expired slice: %+v", expired)
	}

	if err := db.bolt.View(func(tx *bolt.Tx) error {
		partsBk := tx.Bucket(bucketMultipartParts)
		oldPrefix := []byte(oldUpload.UploadID + "/")
		if k, _ := partsBk.Cursor().Seek(oldPrefix); k != nil && bytes.HasPrefix(k, oldPrefix) {
			t.Fatalf("expired part key survived cleanup: %s", k)
		}
		recentPrefix := []byte(recent.UploadID + "/")
		if k, _ := partsBk.Cursor().Seek(recentPrefix); k == nil || !bytes.HasPrefix(k, recentPrefix) {
			t.Fatalf("recent part key was unexpectedly deleted")
		}
		return nil
	}); err != nil {
		t.Fatalf("verify parts after cleanup: %v", err)
	}
}
