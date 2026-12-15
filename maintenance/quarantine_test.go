package maintenance

// What the quarantine surface must refuse, and what it must report. The happy
// paths are in maintenance_test.go.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/ivangsm/jay/meta"
)

// writeObjectFile puts content at the object's location, as a PUT would have.
func writeObjectFile(t *testing.T, db *meta.DB, st interface {
	SafePath(string) (string, error)
}, bucketID, key string, content []byte) string {
	t.Helper()
	obj, err := db.GetObjectMetaAny(bucketID, key)
	if err != nil {
		t.Fatalf("GetObjectMetaAny: %v", err)
	}
	path, err := st.SafePath(obj.LocationRef)
	if err != nil {
		t.Fatalf("SafePath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

// unremovable turns path into a non-empty directory, which os.Remove cannot
// delete — as root too, unlike a permission change.
func unremovable(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(path, "blocker"), 0o755); err != nil {
		t.Fatalf("block: %v", err)
	}
}

// Purge is for quarantined objects. Naming an active one — a typo, a key from
// the wrong listing — used to delete its file and its record.
func TestQuarantine_PurgeRefusesAnActiveObject(t *testing.T) {
	db, st := openTestDB(t)
	qm := NewQuarantineManager(db, st, discardLogger())
	content := []byte("live bytes")
	bucketID, key := createTestBucketAndObject(t, db, content)
	path := writeObjectFile(t, db, st, bucketID, key, content)
	if err := db.RestoreObject(bucketID, key); err != nil {
		t.Fatalf("make it active: %v", err)
	}

	if err := qm.Purge(bucketID, key); !errors.Is(err, meta.ErrObjectNotQuarantined) {
		t.Fatalf("Purge of an active object: err = %v, want ErrObjectNotQuarantined", err)
	}
	if obj, err := db.GetObjectMetaAny(bucketID, key); err != nil || obj.State != "active" {
		t.Fatalf("the active record after a refused purge: %+v, %v", obj, err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != string(content) {
		t.Fatalf("the active object's file after a refused purge: %q, %v", data, err)
	}
}

// Revalidating an active object used to rewrite its record and answer
// "restored".
func TestQuarantine_RevalidateRefusesAnActiveObject(t *testing.T) {
	db, st := openTestDB(t)
	qm := NewQuarantineManager(db, st, discardLogger())
	content := []byte("live bytes")
	bucketID, key := createTestBucketAndObject(t, db, content)
	writeObjectFile(t, db, st, bucketID, key, content)
	if err := db.RestoreObject(bucketID, key); err != nil {
		t.Fatalf("make it active: %v", err)
	}
	before, err := db.GetObjectMetaAny(bucketID, key)
	if err != nil {
		t.Fatalf("get: %v", err)
	}

	restored, err := qm.Revalidate(bucketID, key)
	if !errors.Is(err, meta.ErrObjectNotQuarantined) || restored {
		t.Fatalf("Revalidate of an active object: restored=%v err=%v", restored, err)
	}
	after, err := db.GetObjectMetaAny(bucketID, key)
	if err != nil || !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("the record was rewritten: %v -> %v (%v)", before.UpdatedAt, after.UpdatedAt, err)
	}
}

// A file that cannot be removed fails the purge and keeps the record: still
// quarantined, still listed, and purged once the cause is gone. It used to be
// ignored — the record was deleted and the purge reported success over bytes
// still on disk.
func TestQuarantine_PurgeKeepsTheRecordWhenTheFileCannotBeRemoved(t *testing.T) {
	db, st := openTestDB(t)
	qm := NewQuarantineManager(db, st, discardLogger())
	content := []byte("stuck")
	bucketID, key := createTestBucketAndObject(t, db, content)
	path := writeObjectFile(t, db, st, bucketID, key, content)
	unremovable(t, path)

	if err := qm.Purge(bucketID, key); err == nil {
		t.Fatal("Purge reported success although the file could not be removed")
	}
	if obj, err := db.GetObjectMetaAny(bucketID, key); err != nil || obj.State != "quarantined" {
		t.Fatalf("the record after a failed purge: %+v, %v", obj, err)
	}
	if listed, err := qm.ListQuarantined(); err != nil || len(listed) != 1 {
		t.Fatalf("the object is no longer listed after a failed purge: %v, %v", listed, err)
	}

	if err := os.RemoveAll(path); err != nil {
		t.Fatalf("clear the obstacle: %v", err)
	}
	if err := qm.Purge(bucketID, key); err != nil {
		t.Fatalf("the retried purge: %v", err)
	}
	if _, err := db.GetObjectMetaAny(bucketID, key); !errors.Is(err, meta.ErrObjectNotFound) {
		t.Fatalf("the record survived the retried purge: %v", err)
	}
}

// PurgeAll keeps going past a failure but never reports a partial purge as a
// whole one.
func TestQuarantine_PurgeAllReportsEveryFailure(t *testing.T) {
	db, st := openTestDB(t)
	qm := NewQuarantineManager(db, st, discardLogger())

	var stuck []string
	for i := range 4 {
		content := []byte{byte('a' + i)}
		bucketID, key := createTestBucketAndObject(t, db, content)
		path := writeObjectFile(t, db, st, bucketID, key, content)
		if i%2 == 0 {
			unremovable(t, path)
			stuck = append(stuck, key)
		}
	}

	count, err := qm.PurgeAll()
	var partial *PurgeAllError
	if !errors.As(err, &partial) {
		t.Fatalf("PurgeAll with %d stuck objects: count=%d err=%v, want a *PurgeAllError", len(stuck), count, err)
	}
	if count != 2 || len(partial.Failed) != 2 {
		t.Fatalf("purged %d and reported %d failures, want 2 and 2", count, len(partial.Failed))
	}
	if msg := err.Error(); !strings.Contains(msg, "2 quarantined object(s) could not be purged") {
		t.Fatalf("the error does not say how many were left: %q", msg)
	}
	for _, f := range partial.Failed {
		if f.Error == "" || (f.Key != stuck[0] && f.Key != stuck[1]) {
			t.Fatalf("failure %+v does not name a stuck object with its reason", f)
		}
	}

	listed, err := qm.ListQuarantined()
	if err != nil || len(listed) != 2 {
		t.Fatalf("after the partial purge the quarantine holds %v (%v), want the 2 stuck objects", listed, err)
	}
}

func TestQuarantine_QuarantineInspectRestoreAndPurgeWithRef(t *testing.T) {
	db, st := openTestDB(t)
	qm := NewQuarantineManager(db, st, discardLogger())

	content := []byte("quarantine-ref-roundtrip")
	bucketID, key := createActiveObject(t, db, st, content, "")

	if err := qm.Quarantine(bucketID, key); err != nil {
		t.Fatalf("Quarantine: %v", err)
	}

	listed, err := qm.ListQuarantined()
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListQuarantined: %+v, %v", listed, err)
	}
	if listed[0].QuarantineRef == "" {
		t.Fatal("QuarantineRef should be populated in ListQuarantined")
	}

	// Original LocationRef must be gone; file must live at QuarantineRef.
	if _, err := os.Stat(filepath.Join(st.DataDir(), listed[0].LocationRef)); !os.IsNotExist(err) {
		t.Fatalf("original location should be empty after Quarantine, err=%v", err)
	}
	qAbs, err := st.SafePath(listed[0].QuarantineRef)
	if err != nil {
		t.Fatalf("SafePath QuarantineRef: %v", err)
	}
	if _, err := os.Stat(qAbs); err != nil {
		t.Fatalf("file missing at QuarantineRef %s: %v", listed[0].QuarantineRef, err)
	}

	insp, err := qm.Inspect(bucketID, key)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !insp.FileExists || !insp.ChecksumMatch || insp.Object.QuarantineRef != listed[0].QuarantineRef {
		t.Fatalf("unexpected inspection: %+v", insp)
	}

	// Restore moves the file back to LocationRef, clears QuarantineRef, and activates metadata.
	if err := qm.Restore(bucketID, key); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if _, err := os.Stat(qAbs); !os.IsNotExist(err) {
		t.Fatalf("quarantine file should be gone after Restore, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(st.DataDir(), listed[0].LocationRef)); err != nil {
		t.Fatalf("restored file missing at LocationRef: %v", err)
	}
	obj, err := db.GetObjectMeta(bucketID, key)
	if err != nil {
		t.Fatalf("GetObjectMeta after Restore: %v", err)
	}
	if obj.State != "active" || obj.QuarantineRef != "" {
		t.Fatalf("after Restore: state=%q quarantine_ref=%q", obj.State, obj.QuarantineRef)
	}

	// Quarantine again, then corrupt the quarantined file and verify Restore refuses.
	if err := qm.Quarantine(bucketID, key); err != nil {
		t.Fatalf("second Quarantine: %v", err)
	}
	listed, _ = qm.ListQuarantined()
	qAbs2, _ := st.SafePath(listed[0].QuarantineRef)
	if err := os.WriteFile(qAbs2, []byte("corrupted"), 0o600); err != nil {
		t.Fatalf("corrupt quarantined file: %v", err)
	}
	if err := qm.Restore(bucketID, key); err == nil {
		t.Fatal("Restore must fail on checksum mismatch")
	}

	// Purge removes the file from QuarantineRef and deletes the record.
	if err := qm.Purge(bucketID, key); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if _, err := os.Stat(qAbs2); !os.IsNotExist(err) {
		t.Fatalf("purged quarantine file still exists: %v", err)
	}
	if _, err := db.GetObjectMetaAny(bucketID, key); !errors.Is(err, meta.ErrObjectNotFound) {
		t.Fatalf("purged record still exists: %v", err)
	}
}

func TestQuarantine_PurgeFallbackFindsQuarantineDirWithoutRef(t *testing.T) {
	db, st := openTestDB(t)
	qm := NewQuarantineManager(db, st, discardLogger())

	content := []byte("legacy-quarantine-file")
	bucketID, key := createActiveObject(t, db, st, content, "")
	obj, err := db.GetObjectMetaAny(bucketID, key)
	if err != nil {
		t.Fatalf("GetObjectMetaAny: %v", err)
	}

	// Simulate legacy quarantine: file moved via st.Quarantine (no QuarantineRef saved).
	if err := db.QuarantineObject(bucketID, key); err != nil {
		t.Fatalf("QuarantineObject: %v", err)
	}
	if err := st.Quarantine(obj.LocationRef); err != nil {
		t.Fatalf("st.Quarantine: %v", err)
	}

	if err := qm.Purge(bucketID, key); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(st.DataDir(), "quarantine"))
	if err != nil {
		t.Fatalf("ReadDir quarantine: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected quarantine dir to be empty after Purge, found %d file(s)", len(entries))
	}
}

func TestScrubber_ChecksumMismatchPersistsQuarantineRef(t *testing.T) {
	db, st := openTestDB(t)
	content := []byte("corrupted-on-disk")
	wrongSum := strings.Repeat("0", 64)
	bucketID, key := createActiveObject(t, db, st, content, wrongSum)

	s := newTestScrubber(db, st)
	res := s.RunIncremental(100)
	if res.Quarantined != 1 {
		t.Fatalf("Quarantined = %d, want 1", res.Quarantined)
	}

	obj, err := db.GetObjectMetaAny(bucketID, key)
	if err != nil {
		t.Fatalf("GetObjectMetaAny: %v", err)
	}
	if obj.State != "quarantined" || obj.QuarantineRef == "" {
		t.Fatalf("expected quarantined with QuarantineRef, got state=%q ref=%q", obj.State, obj.QuarantineRef)
	}
	qAbs, err := st.SafePath(obj.QuarantineRef)
	if err != nil {
		t.Fatalf("SafePath: %v", err)
	}
	if got, err := os.ReadFile(qAbs); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("quarantined file at %s mismatch: %v", obj.QuarantineRef, err)
	}

	// Purge uses QuarantineRef and removes both file and record.
	qm := NewQuarantineManager(db, st, discardLogger())
	if err := qm.Purge(bucketID, key); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if _, err := os.Stat(qAbs); !os.IsNotExist(err) {
		t.Fatalf("quarantined file survived Purge: %v", err)
	}
}

func TestScrubber_MultiBucketLastFullScanAndDeletedBucketCleanup(t *testing.T) {
	db, st := openTestDB(t)

	seedBucket := func(name string, count int) *meta.Bucket {
		b := &meta.Bucket{ID: uuid.New().String(), Name: name, Status: "active"}
		if err := db.CreateBucket(b); err != nil {
			t.Fatalf("CreateBucket(%s): %v", name, err)
		}
		for i := range count {
			objID := uuid.New().String()
			data := []byte(name + "-" + string(rune('a'+i)))
			sum, size, loc, err := st.WriteObject(b.ID, objID, bytes.NewReader(data))
			if err != nil {
				t.Fatalf("WriteObject: %v", err)
			}
			if _, err := db.PutObjectMeta(&meta.Object{
				BucketID:       b.ID,
				Key:            string(rune('a'+i)) + ".txt",
				ObjectID:       objID,
				State:          "active",
				SizeBytes:      size,
				ChecksumSHA256: sum,
				LocationRef:    loc,
			}); err != nil {
				t.Fatalf("PutObjectMeta: %v", err)
			}
		}
		return b
	}

	// Bucket A has 1 object (wraps on run 2), Bucket B has 3 objects (wraps on run 4),
	// Bucket C has 2 objects (will be deleted after run 1).
	bA := seedBucket("scrub-a", 1)
	bB := seedBucket("scrub-b", 3)
	bC := seedBucket("scrub-c", 2)

	s := NewScrubber(db, st, discardLogger(), time.Hour, 0, 1)

	// Run 1: all 3 buckets visit their first object, none wraps.
	s.RunIncremental(1)
	if cov := s.Coverage(); cov.LastFullScan != "" {
		t.Fatalf("run 1: unexpected LastFullScan=%q", cov.LastFullScan)
	}

	// Delete bucket C (remove its objects first so DeleteBucket succeeds).
	if _, err := db.DeleteObjectMeta(bC.ID, "a.txt"); err != nil {
		t.Fatalf("delete C a.txt: %v", err)
	}
	if _, err := db.DeleteObjectMeta(bC.ID, "b.txt"); err != nil {
		t.Fatalf("delete C b.txt: %v", err)
	}
	if err := db.DeleteBucket(bC.Name); err != nil {
		t.Fatalf("DeleteBucket(C): %v", err)
	}

	// Run 2: A wraps (wrappedBuckets[A]=true), B visits 2nd object, C is pruned from lastKey/wrappedBuckets.
	s.RunIncremental(1)
	s.mu.Lock()
	_, hasCKey := s.lastKey[bC.ID]
	_, hasCWrap := s.wrappedBuckets[bC.ID]
	s.mu.Unlock()
	if hasCKey || hasCWrap {
		t.Fatalf("deleted bucket C still present: lastKey=%v wrapped=%v", hasCKey, hasCWrap)
	}
	if cov := s.Coverage(); cov.LastFullScan != "" {
		t.Fatalf("run 2: unexpected LastFullScan=%q while B not wrapped", cov.LastFullScan)
	}

	// Run 3: A visits its 1st object again (lastVisited != ""), B visits 3rd object.
	s.RunIncremental(1)
	if cov := s.Coverage(); cov.LastFullScan != "" {
		t.Fatalf("run 3: unexpected LastFullScan=%q while B not wrapped", cov.LastFullScan)
	}

	// Run 4: B wraps -> both A and B wrapped across ticks -> LastFullScan stamped and wrappedBuckets reset.
	s.RunIncremental(1)
	if cov := s.Coverage(); cov.LastFullScan == "" {
		t.Fatalf("run 4: expected LastFullScan to be stamped across multi-bucket ticks")
	}
	s.mu.Lock()
	wrappedLen := len(s.wrappedBuckets)
	s.mu.Unlock()
	if wrappedLen != 0 {
		t.Fatalf("wrappedBuckets should be cleared after full scan, got %d", wrappedLen)
	}
	_ = bA
	_ = bB
}

func TestNewScrubber_LimiterBurstClamped(t *testing.T) {
	db, st := openTestDB(t)
	sLow := NewScrubber(db, st, discardLogger(), time.Hour, 1024, 10)
	if got := sLow.bytesLimiter.Burst(); got != 1<<20 {
		t.Fatalf("low rate burst = %d, want %d", got, 1<<20)
	}
	sMid := NewScrubber(db, st, discardLogger(), time.Hour, 10<<20, 10)
	if got := sMid.bytesLimiter.Burst(); got != 10<<20 {
		t.Fatalf("mid rate burst = %d, want %d", got, 10<<20)
	}
	sHigh := NewScrubber(db, st, discardLogger(), time.Hour, 100<<20, 10)
	if got := sHigh.bytesLimiter.Burst(); got != 50<<20 {
		t.Fatalf("high rate burst = %d, want %d", got, 50<<20)
	}
}
