package meta

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"testing"
	"uuid"

	bolt "go.etcd.io/bbolt"
)

func openObjectsTestDB(t *testing.T) *DB {
	t.Helper()
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestGetBucketAndObject_HappyPath(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "bk", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	obj := &Object{
		BucketID:  bkt.ID,
		Key:       "hello.txt",
		ObjectID:  uuid.New().String(),
		SizeBytes: 11,
		State:     "active",
	}
	if _, err := db.PutObjectMeta(obj); err != nil {
		t.Fatalf("put object: %v", err)
	}

	gotBucket, gotObj, err := db.GetBucketAndObject("bk", "hello.txt")
	if err != nil {
		t.Fatalf("GetBucketAndObject: %v", err)
	}
	if gotBucket == nil || gotBucket.ID != bkt.ID || gotBucket.Name != "bk" {
		t.Fatalf("unexpected bucket: %+v", gotBucket)
	}
	if gotObj == nil || gotObj.Key != "hello.txt" || gotObj.SizeBytes != 11 {
		t.Fatalf("unexpected object: %+v", gotObj)
	}
	if gotObj.State != "active" {
		t.Fatalf("want state=active, got %q", gotObj.State)
	}
}

func TestGetBucketAndObject_BucketMissing(t *testing.T) {
	db := openObjectsTestDB(t)
	_, _, err := db.GetBucketAndObject("ghost", "x")
	if !errors.Is(err, ErrBucketNotFound) {
		t.Fatalf("want ErrBucketNotFound, got %v", err)
	}
}

func TestGetBucketAndObject_ObjectMissing(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "bk", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}

	gotBucket, gotObj, err := db.GetBucketAndObject("bk", "missing.txt")
	if !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("want ErrObjectNotFound, got %v", err)
	}
	if gotObj != nil {
		t.Fatalf("want nil object, got %+v", gotObj)
	}
	if gotBucket == nil || gotBucket.ID != bkt.ID {
		t.Fatalf("want bucket returned alongside ErrObjectNotFound, got %+v", gotBucket)
	}
}

func TestGetBucketAndObject_ObjectQuarantined(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "bk", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	obj := &Object{
		BucketID:  bkt.ID,
		Key:       "q.bin",
		ObjectID:  uuid.New().String(),
		SizeBytes: 42,
		State:     "active",
	}
	if _, err := db.PutObjectMeta(obj); err != nil {
		t.Fatalf("put object: %v", err)
	}
	if err := db.QuarantineObject(bkt.ID, "q.bin"); err != nil {
		t.Fatalf("quarantine: %v", err)
	}

	gotBucket, gotObj, err := db.GetBucketAndObject("bk", "q.bin")
	if !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("want ErrObjectNotFound, got %v", err)
	}
	if gotObj != nil {
		t.Fatalf("want nil object for quarantined record, got %+v", gotObj)
	}
	if gotBucket == nil || gotBucket.ID != bkt.ID {
		t.Fatalf("want bucket returned alongside ErrObjectNotFound, got %+v", gotBucket)
	}
}

// seedListObjectsBucket inserts `n` active objects with zero-padded numeric
// suffixes under `prefix`. Keys sort lexicographically.
func seedListObjectsBucket(t *testing.T, db *DB, bucketID, prefix string, n int) []string {
	t.Helper()
	keys := make([]string, 0, n)
	for i := range n {
		key := fmt.Sprintf("%s%06d", prefix, i)
		keys = append(keys, key)
		obj := &Object{
			BucketID:  bucketID,
			Key:       key,
			ObjectID:  uuid.New().String(),
			SizeBytes: int64(i),
			State:     "active",
		}
		if _, err := db.PutObjectMeta(obj); err != nil {
			t.Fatalf("put object %q: %v", key, err)
		}
	}
	return keys
}

func TestListObjectsPaginatedSemantics_TruncationAndResume(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "page", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	const total = 275
	keys := seedListObjectsBucket(t, db, bkt.ID, "k/", total)

	// Page 1: maxKeys=100, expect truncation at the 100th active object.
	page1, err := db.ListObjects(bkt.ID, "", "", "", 100)
	if err != nil {
		t.Fatalf("page1 ListObjects: %v", err)
	}
	if !page1.IsTruncated {
		t.Fatalf("page1: want IsTruncated=true, got false")
	}
	if len(page1.Objects) != 100 {
		t.Fatalf("page1: want 100 objects, got %d", len(page1.Objects))
	}
	if page1.NextStartAfter != keys[99] {
		t.Fatalf("page1: want NextStartAfter=%q, got %q", keys[99], page1.NextStartAfter)
	}
	for i, o := range page1.Objects {
		if o.Key != keys[i] {
			t.Fatalf("page1[%d]: want key %q, got %q", i, keys[i], o.Key)
		}
	}

	// Page 2: resume from NextStartAfter, expect the next 100, disjoint.
	page2, err := db.ListObjects(bkt.ID, "", "", page1.NextStartAfter, 100)
	if err != nil {
		t.Fatalf("page2 ListObjects: %v", err)
	}
	if !page2.IsTruncated {
		t.Fatalf("page2: want IsTruncated=true, got false")
	}
	if len(page2.Objects) != 100 {
		t.Fatalf("page2: want 100 objects, got %d", len(page2.Objects))
	}
	if page2.NextStartAfter != keys[199] {
		t.Fatalf("page2: want NextStartAfter=%q, got %q", keys[199], page2.NextStartAfter)
	}
	for i, o := range page2.Objects {
		if o.Key != keys[100+i] {
			t.Fatalf("page2[%d]: want key %q, got %q", i, keys[100+i], o.Key)
		}
	}

	// Disjointness check.
	seen := make(map[string]bool, 200)
	for _, o := range page1.Objects {
		seen[o.Key] = true
	}
	for _, o := range page2.Objects {
		if seen[o.Key] {
			t.Fatalf("page2 reintroduced key %q from page1", o.Key)
		}
	}

	// Page 3: 75 remaining, not truncated.
	page3, err := db.ListObjects(bkt.ID, "", "", page2.NextStartAfter, 100)
	if err != nil {
		t.Fatalf("page3 ListObjects: %v", err)
	}
	if page3.IsTruncated {
		t.Fatalf("page3: want IsTruncated=false, got true")
	}
	if len(page3.Objects) != total-200 {
		t.Fatalf("page3: want %d objects, got %d", total-200, len(page3.Objects))
	}
	if page3.NextStartAfter != keys[total-1] {
		t.Fatalf("page3: want NextStartAfter=%q, got %q", keys[total-1], page3.NextStartAfter)
	}
}

func TestListObjectsPaginatedSemantics_DelimiterCommonPrefixes(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "dlm", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}

	// Keys: a/1, a/2, b/1, top. With prefix="" and delimiter="/", the expected
	// result is CommonPrefixes=[a/, b/] and Objects=[top].
	inputs := []string{"a/1", "a/2", "b/1", "top"}
	for _, k := range inputs {
		obj := &Object{
			BucketID:  bkt.ID,
			Key:       k,
			ObjectID:  uuid.New().String(),
			SizeBytes: 1,
			State:     "active",
		}
		if _, err := db.PutObjectMeta(obj); err != nil {
			t.Fatalf("put %q: %v", k, err)
		}
	}

	res, err := db.ListObjects(bkt.ID, "", "/", "", 1000)
	if err != nil {
		t.Fatalf("ListObjects: %v", err)
	}
	if res.IsTruncated {
		t.Fatalf("want IsTruncated=false, got true")
	}
	wantPrefixes := []string{"a/", "b/"}
	if len(res.CommonPrefixes) != len(wantPrefixes) {
		t.Fatalf("common prefixes: want %v, got %v", wantPrefixes, res.CommonPrefixes)
	}
	for i, cp := range res.CommonPrefixes {
		if cp != wantPrefixes[i] {
			t.Fatalf("common prefixes[%d]: want %q, got %q", i, wantPrefixes[i], cp)
		}
	}
	if len(res.Objects) != 1 || res.Objects[0].Key != "top" {
		t.Fatalf("objects: want [top], got %+v", res.Objects)
	}

	// With prefix="a/" and delimiter="/", expect both a/1 and a/2 as flat
	// objects (no further delimiter appears in the rest).
	res, err = db.ListObjects(bkt.ID, "a/", "/", "", 1000)
	if err != nil {
		t.Fatalf("ListObjects(a/): %v", err)
	}
	if res.IsTruncated {
		t.Fatalf("a/: want IsTruncated=false, got true")
	}
	if len(res.CommonPrefixes) != 0 {
		t.Fatalf("a/: want no common prefixes, got %v", res.CommonPrefixes)
	}
	if len(res.Objects) != 2 {
		t.Fatalf("a/: want 2 objects, got %d", len(res.Objects))
	}
	if res.Objects[0].Key != "a/1" || res.Objects[1].Key != "a/2" {
		t.Fatalf("a/: unexpected objects: %+v", res.Objects)
	}
}

func TestListObjectsPaginatedSemantics_EmptyBucket(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "empty", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	res, err := db.ListObjects(bkt.ID, "", "", "", 100)
	if err != nil {
		t.Fatalf("ListObjects: %v", err)
	}
	if res.IsTruncated {
		t.Fatalf("want IsTruncated=false")
	}
	if len(res.Objects) != 0 {
		t.Fatalf("want 0 objects, got %d", len(res.Objects))
	}
	if res.NextStartAfter != "" {
		t.Fatalf("want empty NextStartAfter, got %q", res.NextStartAfter)
	}
}

func TestListObjectsPaginatedSemantics_BatchBoundaryTruncation(t *testing.T) {
	// bbolt is read in batches of listBatchSize. A request for exactly a
	// batch-aligned number of keys, with more behind, must still set
	// IsTruncated, which needs a cross-batch lookahead.
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "batch", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	keys := seedListObjectsBucket(t, db, bkt.ID, "x/", 101)

	res, err := db.ListObjects(bkt.ID, "", "", "", 100)
	if err != nil {
		t.Fatalf("ListObjects: %v", err)
	}
	if !res.IsTruncated {
		t.Fatalf("want IsTruncated=true when max+1 keys exist, got false")
	}
	if len(res.Objects) != 100 {
		t.Fatalf("want 100 objects, got %d", len(res.Objects))
	}
	if res.NextStartAfter != keys[99] {
		t.Fatalf("want NextStartAfter=%q, got %q", keys[99], res.NextStartAfter)
	}

	// Same scenario but bucket has exactly 100 — must NOT be truncated.
	bkt2 := &Bucket{ID: uuid.New().String(), Name: "batch2", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt2); err != nil {
		t.Fatalf("create bucket2: %v", err)
	}
	seedListObjectsBucket(t, db, bkt2.ID, "x/", 100)
	res2, err := db.ListObjects(bkt2.ID, "", "", "", 100)
	if err != nil {
		t.Fatalf("ListObjects (exact): %v", err)
	}
	if res2.IsTruncated {
		t.Fatalf("exact-100: want IsTruncated=false, got true")
	}
	if len(res2.Objects) != 100 {
		t.Fatalf("exact-100: want 100 objects, got %d", len(res2.Objects))
	}
}

func TestListObjectsPaginatedSemantics_PrefixNoMatches(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "pfx", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	seedListObjectsBucket(t, db, bkt.ID, "foo/", 10)

	res, err := db.ListObjects(bkt.ID, "bar/", "", "", 100)
	if err != nil {
		t.Fatalf("ListObjects: %v", err)
	}
	if res.IsTruncated {
		t.Fatalf("want IsTruncated=false")
	}
	if len(res.Objects) != 0 {
		t.Fatalf("want 0 objects, got %d", len(res.Objects))
	}
}

// putActiveObjects inserts the given keys as active objects.
func putActiveObjects(t *testing.T, db *DB, bucketID string, keys ...string) {
	t.Helper()
	for _, k := range keys {
		obj := &Object{
			BucketID:  bucketID,
			Key:       k,
			ObjectID:  uuid.New().String(),
			SizeBytes: 1,
			State:     "active",
		}
		if _, err := db.PutObjectMeta(obj); err != nil {
			t.Fatalf("put %q: %v", k, err)
		}
	}
}

// drainList pages through ListObjects following NextStartAfter, returning the
// concatenated objects and common prefixes. Fails the test if pagination does
// not terminate (i.e. the continuation token stops making progress).
func drainList(t *testing.T, db *DB, bucketID, prefix, delimiter string, maxKeys int) (objects, prefixes []string) {
	t.Helper()
	startAfter := ""
	for page := 0; ; page++ {
		if page > 50 {
			t.Fatalf("pagination did not terminate after 50 pages (startAfter=%q)", startAfter)
		}
		res, err := db.ListObjects(bucketID, prefix, delimiter, startAfter, maxKeys)
		if err != nil {
			t.Fatalf("ListObjects page %d: %v", page, err)
		}
		for _, o := range res.Objects {
			objects = append(objects, o.Key)
		}
		prefixes = append(prefixes, res.CommonPrefixes...)
		if !res.IsTruncated {
			return objects, prefixes
		}
		if res.NextStartAfter == "" || res.NextStartAfter == startAfter {
			t.Fatalf("page %d: truncated but NextStartAfter=%q does not advance past %q",
				page, res.NextStartAfter, startAfter)
		}
		startAfter = res.NextStartAfter
	}
}

func assertNoDuplicates(t *testing.T, label string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: want %v, got %v", label, want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s: want %v, got %v", label, want, got)
		}
	}
}

func TestListObjects_DelimiterPagination_NoDuplicateCommonPrefixes(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "cpp", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	putActiveObjects(t, db, bkt.ID, "a/1", "a/2", "b/1", "b/2", "c/1")

	objects, prefixes := drainList(t, db, bkt.ID, "", "/", 2)
	if len(objects) != 0 {
		t.Fatalf("want no top-level objects, got %v", objects)
	}
	assertNoDuplicates(t, "common prefixes", prefixes, []string{"a/", "b/", "c/"})
}

func TestListObjects_DelimiterPagination_MixedRootObjectsAndPrefixes(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "mix", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	// Sorted order: a/1, a/2, b.txt, c/1, c/2, d.txt, e/1
	putActiveObjects(t, db, bkt.ID, "a/1", "a/2", "b.txt", "c/1", "c/2", "d.txt", "e/1")

	for _, maxKeys := range []int{1, 2, 3} {
		objects, prefixes := drainList(t, db, bkt.ID, "", "/", maxKeys)
		assertNoDuplicates(t, "objects (maxKeys="+strconv.Itoa(maxKeys)+")", objects,
			[]string{"b.txt", "d.txt"})
		assertNoDuplicates(t, "common prefixes (maxKeys="+strconv.Itoa(maxKeys)+")", prefixes,
			[]string{"a/", "c/", "e/"})
	}
}

func TestListObjects_DelimiterPagination_TrailingCommonPrefixTruncates(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "trail", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	putActiveObjects(t, db, bkt.ID, "a/1", "a/2", "b/1")

	// maxKeys=1 → page 1 emits only common prefix "a/". NextStartAfter must point
	// past the last key rolled up into "a/" (i.e. "a/2"), never to "" or "a/1".
	page1, err := db.ListObjects(bkt.ID, "", "/", "", 1)
	if err != nil {
		t.Fatalf("page1: %v", err)
	}
	if !page1.IsTruncated {
		t.Fatalf("page1: want IsTruncated=true")
	}
	if len(page1.CommonPrefixes) != 1 || page1.CommonPrefixes[0] != "a/" {
		t.Fatalf("page1: want [a/], got %v", page1.CommonPrefixes)
	}
	if page1.NextStartAfter != "a/2" {
		t.Fatalf("page1: want NextStartAfter=%q, got %q", "a/2", page1.NextStartAfter)
	}

	page2, err := db.ListObjects(bkt.ID, "", "/", page1.NextStartAfter, 1)
	if err != nil {
		t.Fatalf("page2: %v", err)
	}
	if page2.IsTruncated {
		t.Fatalf("page2: want IsTruncated=false")
	}
	if len(page2.CommonPrefixes) != 1 || page2.CommonPrefixes[0] != "b/" {
		t.Fatalf("page2: want [b/], got %v", page2.CommonPrefixes)
	}
}

func TestListObjects_NoDelimiterPagination_Unchanged(t *testing.T) {
	// Regression guard: without a delimiter, NextStartAfter must still be the key
	// of the last object returned, and pages must remain disjoint.
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "flat", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	keys := seedListObjectsBucket(t, db, bkt.ID, "k/", 7)

	res, err := db.ListObjects(bkt.ID, "", "", "", 3)
	if err != nil {
		t.Fatalf("ListObjects: %v", err)
	}
	if !res.IsTruncated || res.NextStartAfter != keys[2] {
		t.Fatalf("want truncated with NextStartAfter=%q, got truncated=%v next=%q",
			keys[2], res.IsTruncated, res.NextStartAfter)
	}

	objects, prefixes := drainList(t, db, bkt.ID, "", "", 3)
	if len(prefixes) != 0 {
		t.Fatalf("want no common prefixes, got %v", prefixes)
	}
	assertNoDuplicates(t, "objects", objects, keys)
}

func TestQuarantineObjectIfMatch(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "qmatch", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}

	origID := uuid.New().String()
	obj := &Object{
		BucketID:  bkt.ID,
		Key:       "k1",
		ObjectID:  origID,
		SizeBytes: 100,
		State:     "active",
	}
	if _, err := db.PutObjectMeta(obj); err != nil {
		t.Fatalf("PutObjectMeta: %v", err)
	}

	// Missing bucket / missing key -> (false, nil).
	ok, err := db.QuarantineObjectIfMatch("no-such-bucket", "k1", origID)
	if err != nil || ok {
		t.Fatalf("missing bucket: want (false, nil), got (%v, %v)", ok, err)
	}
	ok, err = db.QuarantineObjectIfMatch(bkt.ID, "missing-key", origID)
	if err != nil || ok {
		t.Fatalf("missing key: want (false, nil), got (%v, %v)", ok, err)
	}

	// Mismatched ObjectID -> (false, nil), object and stats stay intact.
	ok, err = db.QuarantineObjectIfMatch(bkt.ID, "k1", uuid.New().String())
	if err != nil || ok {
		t.Fatalf("mismatch ObjectID: want (false, nil), got (%v, %v)", ok, err)
	}
	count, totalSize, err := db.BucketStats(bkt.ID)
	if err != nil || count != 1 || totalSize != 100 {
		t.Fatalf("stats after mismatch: count=%d totalSize=%d err=%v", count, totalSize, err)
	}

	// Matching ObjectID -> (true, nil), quarantined and stats decremented.
	ok, err = db.QuarantineObjectIfMatch(bkt.ID, "k1", origID)
	if err != nil || !ok {
		t.Fatalf("match ObjectID: want (true, nil), got (%v, %v)", ok, err)
	}
	got, err := db.GetObjectMetaAny(bkt.ID, "k1")
	if err != nil {
		t.Fatalf("GetObjectMetaAny: %v", err)
	}
	if got.State != "quarantined" {
		t.Fatalf("want state=quarantined, got %q", got.State)
	}
	count, totalSize, err = db.BucketStats(bkt.ID)
	if err != nil || count != 0 || totalSize != 0 {
		t.Fatalf("stats after quarantine: want (0, 0), got (%d, %d), err=%v", count, totalSize, err)
	}

	// Already quarantined -> (false, nil).
	ok, err = db.QuarantineObjectIfMatch(bkt.ID, "k1", origID)
	if err != nil || ok {
		t.Fatalf("already quarantined: want (false, nil), got (%v, %v)", ok, err)
	}

	// Overwrite with new ObjectID; stale ObjectID must return (false, nil) and leave new object & stats intact.
	newID := uuid.New().String()
	newObj := &Object{
		BucketID:  bkt.ID,
		Key:       "k2",
		ObjectID:  newID,
		SizeBytes: 250,
		State:     "active",
	}
	if _, err := db.PutObjectMeta(newObj); err != nil {
		t.Fatalf("PutObjectMeta k2: %v", err)
	}
	newerID := uuid.New().String()
	if _, err := db.PutObjectMeta(&Object{
		BucketID:  bkt.ID,
		Key:       "k2",
		ObjectID:  newerID,
		SizeBytes: 300,
		State:     "active",
	}); err != nil {
		t.Fatalf("overwrite k2: %v", err)
	}

	ok, err = db.QuarantineObjectIfMatch(bkt.ID, "k2", newID)
	if err != nil || ok {
		t.Fatalf("stale ObjectID after overwrite: want (false, nil), got (%v, %v)", ok, err)
	}
	got2, err := db.GetObjectMetaAny(bkt.ID, "k2")
	if err != nil {
		t.Fatalf("GetObjectMetaAny k2: %v", err)
	}
	if got2.State != "active" || got2.ObjectID != newerID {
		t.Fatalf("new object mutated: state=%q objectID=%q", got2.State, got2.ObjectID)
	}
	count, totalSize, err = db.BucketStats(bkt.ID)
	if err != nil || count != 1 || totalSize != 300 {
		t.Fatalf("stats after stale quarantine attempt: want (1, 300), got (%d, %d), err=%v", count, totalSize, err)
	}
}

func TestDecodeFailureHook_ScanObjectsAndListObjects(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "corrupt-objs", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("create bucket: %v", err)
	}

	putActiveObjects(t, db, bkt.ID, "good-1", "good-2")

	// Inject a corrupt record into obj:<bucketID>.
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(objectsBucketName(bkt.ID)).Put([]byte("bad-record"), []byte("{not-valid"))
	}); err != nil {
		t.Fatalf("inject corrupt record: %v", err)
	}

	var reported []string
	db.SetDecodeFailureHook(func(bucket, key string) {
		reported = append(reported, bucket+"/"+key)
	})

	// 1. ScanObjects reports decode failure and returns decodeFailures == 1.
	var visited []string
	decodeFailures, err := db.ScanObjects(bkt.ID, func(obj Object) error {
		visited = append(visited, obj.Key)
		return nil
	})
	if err != nil {
		t.Fatalf("ScanObjects: %v", err)
	}
	if decodeFailures != 1 {
		t.Fatalf("ScanObjects decodeFailures = %d, want 1", decodeFailures)
	}
	if len(visited) != 2 {
		t.Fatalf("ScanObjects visited %v, want 2 objects", visited)
	}
	wantReport := string(objectsBucketName(bkt.ID)) + "/bad-record"
	if len(reported) != 1 || reported[0] != wantReport {
		t.Fatalf("ScanObjects hook reported %v, want [%q]", reported, wantReport)
	}

	// 2. ListObjects also fires the decode failure hook for the corrupt record.
	reported = nil
	res, err := db.ListObjects(bkt.ID, "", "", "", 100)
	if err != nil {
		t.Fatalf("ListObjects: %v", err)
	}
	if len(res.Objects) != 2 {
		t.Fatalf("ListObjects objects = %d, want 2", len(res.Objects))
	}
	if len(reported) != 1 || reported[0] != wantReport {
		t.Fatalf("ListObjects hook reported %v, want [%q]", reported, wantReport)
	}
}

func TestDeleteObjectsBatch(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "batch-del", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	for _, item := range []struct {
		key  string
		size int64
	}{
		{"a.txt", 100},
		{"b.txt", 250},
		{"c.txt", 400},
		{"q.txt", 900},
	} {
		if _, err := db.PutObjectMeta(&Object{
			BucketID:  bkt.ID,
			Key:       item.key,
			ObjectID:  uuid.New().String(),
			SizeBytes: item.size,
			State:     "active",
		}); err != nil {
			t.Fatalf("PutObjectMeta %s: %v", item.key, err)
		}
	}
	if err := db.QuarantineObject(bkt.ID, "q.txt"); err != nil {
		t.Fatalf("QuarantineObject: %v", err)
	}

	var hookCalls int
	db.SetDeletionHook(func() { hookCalls++ })
	t.Cleanup(func() { db.SetDeletionHook(nil) })

	// Empty key slice is a no-op and does not fire the deletion hook.
	if del, err := db.DeleteObjectsBatch(bkt.ID, nil); err != nil || len(del) != 0 {
		t.Fatalf("empty batch: del=%v err=%v", del, err)
	}
	if hookCalls != 0 {
		t.Fatalf("hookCalls after empty batch = %d, want 0", hookCalls)
	}

	// Nonexistent bucket with non-empty keys returns ErrBucketNotFound.
	if _, err := db.DeleteObjectsBatch("no-such-bucket", []string{"a.txt"}); !errors.Is(err, ErrBucketNotFound) {
		t.Fatalf("missing bucket: got %v, want ErrBucketNotFound", err)
	}

	// Batch with active keys, duplicate key, missing key, and quarantined key.
	var txBefore, txAfter int
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		txBefore = tx.ID()
		return nil
	}); err != nil {
		t.Fatalf("read txBefore: %v", err)
	}
	deleted, err := db.DeleteObjectsBatch(bkt.ID, []string{"a.txt", "a.txt", "missing.txt", "q.txt", "b.txt"})
	if err != nil {
		t.Fatalf("DeleteObjectsBatch: %v", err)
	}
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		txAfter = tx.ID()
		return nil
	}); err != nil {
		t.Fatalf("read txAfter: %v", err)
	}
	if txAfter-txBefore != 1 {
		t.Fatalf("expected exactly 1 write transaction, got %d", txAfter-txBefore)
	}
	if len(deleted) != 2 {
		t.Fatalf("deleted len = %d, want 2 (%+v)", len(deleted), deleted)
	}
	if hookCalls != 1 {
		t.Fatalf("hookCalls = %d, want 1", hookCalls)
	}

	// Stats should reflect only c.txt (1 object, 400 bytes).
	count, totalSize, err := db.BucketStats(bkt.ID)
	if err != nil || count != 1 || totalSize != 400 {
		t.Fatalf("BucketStats = (%d, %d, %v), want (1, 400, nil)", count, totalSize, err)
	}
	// Quarantined object must remain untouched.
	if qObj, err := db.GetObjectMetaAny(bkt.ID, "q.txt"); err != nil || qObj.State != "quarantined" {
		t.Fatalf("quarantined object unexpectedly altered: obj=%+v err=%v", qObj, err)
	}

	// Batch where nothing matched must not fire the deletion hook.
	if del, err := db.DeleteObjectsBatch(bkt.ID, []string{"missing.txt", "q.txt"}); err != nil || len(del) != 0 {
		t.Fatalf("no-match batch: del=%v err=%v", del, err)
	}
	if hookCalls != 1 {
		t.Fatalf("hookCalls after no-match batch = %d, want 1", hookCalls)
	}
}

func TestDeleteObjectMetaAny_UpdatesStatsOnlyWhenActive(t *testing.T) {
	db := openObjectsTestDB(t)
	bkt := &Bucket{ID: uuid.New().String(), Name: "any-stats", Visibility: "private", Status: "active"}
	if err := db.CreateBucket(bkt); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	for _, item := range []struct {
		key  string
		size int64
	}{
		{"active.bin", 120},
		{"quar.bin", 80},
	} {
		if _, err := db.PutObjectMeta(&Object{
			BucketID:  bkt.ID,
			Key:       item.key,
			ObjectID:  uuid.New().String(),
			SizeBytes: item.size,
			State:     "active",
		}); err != nil {
			t.Fatalf("PutObjectMeta %s: %v", item.key, err)
		}
	}
	if err := db.QuarantineObject(bkt.ID, "quar.bin"); err != nil {
		t.Fatalf("QuarantineObject: %v", err)
	}
	if count, size, err := db.BucketStats(bkt.ID); err != nil || count != 1 || size != 120 {
		t.Fatalf("initial stats = (%d, %d, %v), want (1, 120, nil)", count, size, err)
	}

	// Deleting quarantined object via DeleteObjectMetaAny must not double-decrement.
	if err := db.DeleteObjectMetaAny(bkt.ID, "quar.bin"); err != nil {
		t.Fatalf("DeleteObjectMetaAny quar: %v", err)
	}
	if count, size, err := db.BucketStats(bkt.ID); err != nil || count != 1 || size != 120 {
		t.Fatalf("after deleting quarantined: stats = (%d, %d, %v), want (1, 120, nil)", count, size, err)
	}

	// Deleting active object via DeleteObjectMetaAny decrements bucket_stats.
	if err := db.DeleteObjectMetaAny(bkt.ID, "active.bin"); err != nil {
		t.Fatalf("DeleteObjectMetaAny active: %v", err)
	}
	if count, size, err := db.BucketStats(bkt.ID); err != nil || count != 0 || size != 0 {
		t.Fatalf("after deleting active: stats = (%d, %d, %v), want (0, 0, nil)", count, size, err)
	}
}
