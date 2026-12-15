package meta

import (
	"encoding/binary"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/ivangsm/jay/internal/jsonx"
	bolt "go.etcd.io/bbolt"
)

// MaxBucketsPerAccount is the maximum number of buckets a single account may own.
const MaxBucketsPerAccount = 1000

// Sentinel errors for bucket operations. Callers branch on them with errors.Is,
// and the S3 layer maps each to its own status code.
var (
	ErrBucketExists        = errors.New("bucket already exists")
	ErrBucketNotFound      = errors.New("bucket not found")
	ErrBucketNotEmpty      = errors.New("bucket is not empty")
	ErrBucketLimitExceeded = errors.New("account bucket limit exceeded")
	ErrInvalidBucketPolicy = errors.New("bucket policy is not valid JSON")
	ErrInvalidVisibility   = errors.New("bucket visibility must be private or public-read")
)

// The two visibilities jay implements.
//
// They are constants because the string is a decision, not a label: "public-read"
// is what auth.AuthorizeBucketAccess compares against to let a stranger — and an
// anonymous caller — read objects. A typo in a literal somewhere would not fail,
// it would silently mean "private", which is why the setter validates against
// ValidVisibility instead of writing whatever it was handed.
const (
	// VisibilityPrivate is the default: only the owning account, a token
	// explicitly scoped to the bucket, or an allow statement in its policy.
	VisibilityPrivate = "private"
	// VisibilityPublicRead grants object:get and object:list to everyone,
	// credentials included or not. Never writes.
	VisibilityPublicRead = "public-read"
)

// ValidVisibility reports whether v is a visibility jay implements.
func ValidVisibility(v string) bool {
	return v == VisibilityPrivate || v == VisibilityPublicRead
}

// bucketStatsEntry is the 16-byte layout of a maintained counter:
//
//	big-endian int64 count || big-endian int64 total_size
const bucketStatsEntrySize = 16

func encodeBucketStatsEntry(count, totalSize int64) []byte {
	var buf [bucketStatsEntrySize]byte
	binary.BigEndian.PutUint64(buf[0:8], uint64(count))
	binary.BigEndian.PutUint64(buf[8:16], uint64(totalSize))
	return buf[:]
}

func decodeBucketStatsEntry(b []byte) (count, totalSize int64, ok bool) {
	if len(b) != bucketStatsEntrySize {
		return 0, 0, false
	}
	count = int64(binary.BigEndian.Uint64(b[0:8]))
	totalSize = int64(binary.BigEndian.Uint64(b[8:16]))
	return count, totalSize, true
}

// addBucketStat atomically applies a delta to the maintained bucket_stats
// counter for bucketID within the given write transaction. It lazily creates
// a zero entry if none exists.
func addBucketStat(tx *bolt.Tx, bucketID string, dCount, dSize int64) error {
	sys := tx.Bucket(bucketSys)
	if sys == nil {
		return errors.New("meta: sys bucket missing")
	}
	stats := sys.Bucket(sysBucketStats)
	if stats == nil {
		return errors.New("meta: sys/bucket_stats bucket missing")
	}
	key := []byte(bucketID)
	var count, totalSize int64
	if existing := stats.Get(key); existing != nil {
		c, s, ok := decodeBucketStatsEntry(existing)
		if ok {
			count, totalSize = c, s
		}
	}
	count += dCount
	totalSize += dSize
	if count < 0 {
		count = 0
	}
	if totalSize < 0 {
		totalSize = 0
	}
	if err := stats.Put(key, encodeBucketStatsEntry(count, totalSize)); err != nil {
		return fmt.Errorf("meta: update bucket_stats: %w", err)
	}
	return nil
}

// accountBucketCountGet reads the current per-account bucket count inside tx.
// Missing entry lazy-inits to 0.
func accountBucketCountGet(tx *bolt.Tx, accountID string) int64 {
	sys := tx.Bucket(bucketSys)
	if sys == nil {
		return 0
	}
	bk := sys.Bucket(sysAccountBucketCount)
	if bk == nil {
		return 0
	}
	raw := bk.Get([]byte(accountID))
	if len(raw) != 8 {
		return 0
	}
	return int64(binary.BigEndian.Uint64(raw))
}

// accountBucketCountAdd atomically adjusts the per-account bucket count.
// It refuses to go below 0 (skipping the write rather than clamping noisily).
func accountBucketCountAdd(tx *bolt.Tx, accountID string, delta int64) error {
	sys := tx.Bucket(bucketSys)
	if sys == nil {
		return errors.New("meta: sys bucket missing")
	}
	bk := sys.Bucket(sysAccountBucketCount)
	if bk == nil {
		return errors.New("meta: sys/account_bucket_count bucket missing")
	}
	key := []byte(accountID)
	var current int64
	if raw := bk.Get(key); len(raw) == 8 {
		current = int64(binary.BigEndian.Uint64(raw))
	}
	next := current + delta
	if next < 0 {
		return nil
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(next))
	if err := bk.Put(key, buf[:]); err != nil {
		return fmt.Errorf("meta: update account_bucket_count: %w", err)
	}
	return nil
}

// CreateBucket creates a new bucket. Returns ErrBucketExists if the name is taken.
func (db *DB) CreateBucket(b *Bucket) error {
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now().UTC()
	}
	if b.Status == "" {
		b.Status = "active"
	}
	if b.Visibility == "" {
		b.Visibility = VisibilityPrivate
	}

	return db.bolt.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketBuckets)
		if bk.Get([]byte(b.Name)) != nil {
			return ErrBucketExists
		}

		// Enforce per-account bucket limit using the maintained counter.
		if b.OwnerAccountID != "" {
			current := accountBucketCountGet(tx, b.OwnerAccountID)
			if current >= MaxBucketsPerAccount {
				return ErrBucketLimitExceeded
			}
		}

		if err := putRecordTx(tx, bucketBuckets, []byte(b.Name), b); err != nil {
			return err
		}
		// Reverse index
		byID := tx.Bucket(bucketBucketsID)
		if err := byID.Put([]byte(b.ID), []byte(b.Name)); err != nil {
			return err
		}
		// Create the per-bucket objects bbolt bucket
		if _, err := tx.CreateBucketIfNotExists(objectsBucketName(b.ID)); err != nil {
			return fmt.Errorf("meta: create obj bucket: %w", err)
		}
		// Initialize the stats counter to (0, 0) so RebuildAllBucketStatsIfMissing
		// will not clobber it later.
		sys := tx.Bucket(bucketSys).Bucket(sysBucketStats)
		if sys.Get([]byte(b.ID)) == nil {
			if err := sys.Put([]byte(b.ID), encodeBucketStatsEntry(0, 0)); err != nil {
				return fmt.Errorf("meta: init bucket_stats: %w", err)
			}
		}
		// Increment per-account bucket count.
		if b.OwnerAccountID != "" {
			if err := accountBucketCountAdd(tx, b.OwnerAccountID, 1); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetBucket retrieves a bucket by name.
func (db *DB) GetBucket(name string) (*Bucket, error) {
	return db.getRecord[Bucket](bucketBuckets, name, ErrBucketNotFound)
}

// GetBucketByID retrieves a bucket by its ID.
//
// A thin wrapper over getRecordTx: what it adds is the hop through the id→name
// reverse index, and both reads have to happen in the SAME transaction. Split
// across two, a concurrent DeleteBucket landing between them would leave the
// index and the record disagreeing.
func (db *DB) GetBucketByID(id string) (*Bucket, error) {
	var out *Bucket
	err := db.bolt.View(func(tx *bolt.Tx) error {
		idx := tx.Bucket(bucketBucketsID)
		if idx == nil {
			return ErrBucketNotFound
		}
		name := idx.Get([]byte(id))
		if name == nil {
			return ErrBucketNotFound
		}
		b, err := getRecordTx[Bucket](tx, bucketBuckets, name, ErrBucketNotFound)
		if err != nil {
			return err
		}
		out = b
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetBucketInvalidateHook registers a callback invoked after a bucket's
// visibility, policy, or existence is mutated.
func (db *DB) SetBucketInvalidateHook(fn func(bucketName string)) {
	db.hookMu.Lock()
	db.bucketInvalidateHook = fn
	db.hookMu.Unlock()
}

func (db *DB) fireBucketInvalidate(bucketName string) {
	db.hookMu.RLock()
	fn := db.bucketInvalidateHook
	db.hookMu.RUnlock()
	if fn != nil {
		fn(bucketName)
	}
}

// DeleteBucket removes a bucket by name. Fails if objects exist in it.
func (db *DB) DeleteBucket(name string) error {
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketBuckets)
		data := bk.Get([]byte(name))
		if data == nil {
			return ErrBucketNotFound
		}
		b, err := getRecordTx[Bucket](tx, bucketBuckets, []byte(name), ErrBucketNotFound)
		if err != nil {
			return err
		}

		// Check if bucket has objects
		objBucket := tx.Bucket(objectsBucketName(b.ID))
		if objBucket != nil {
			c := objBucket.Cursor()
			k, _ := c.First()
			if k != nil {
				return ErrBucketNotEmpty
			}
		}

		// Check if bucket has active multipart uploads
		if mpBucket := tx.Bucket(bucketMultipart); mpBucket != nil {
			var hasActiveUpload bool
			if err := mpBucket.ForEach(func(k, v []byte) error {
				var u MultipartUpload
				if err := jsonv2.Unmarshal(v, &u, jsonx.Wire); err != nil {
					db.reportDecodeFailure(bucketMultipart, string(k), err)
					return nil
				}
				if u.BucketID == b.ID && (u.State == "initiated" || u.State == "active" || u.State == "completing") {
					hasActiveUpload = true
					return errStopScan
				}
				return nil
			}); err != nil && !errors.Is(err, errStopScan) {
				return err
			}
			if hasActiveUpload {
				return ErrBucketNotEmpty
			}
		}

		if err := bk.Delete([]byte(name)); err != nil {
			return err
		}
		if err := tx.Bucket(bucketBucketsID).Delete([]byte(b.ID)); err != nil {
			return err
		}
		if objBucket != nil {
			if err := tx.DeleteBucket(objectsBucketName(b.ID)); err != nil {
				return err
			}
		}
		// Drop the maintained stats entry.
		if stats := tx.Bucket(bucketSys).Bucket(sysBucketStats); stats != nil {
			if err := stats.Delete([]byte(b.ID)); err != nil {
				return fmt.Errorf("meta: delete bucket_stats: %w", err)
			}
		}
		// Decrement per-account bucket count.
		if b.OwnerAccountID != "" {
			if err := accountBucketCountAdd(tx, b.OwnerAccountID, -1); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		db.fireBucketInvalidate(name)
	}
	return err
}

// ListBuckets returns all buckets, optionally filtered by owner account.
func (db *DB) ListBuckets(ownerAccountID string) ([]Bucket, error) {
	return db.listRecords(bucketBuckets, func(b *Bucket) bool {
		return ownerAccountID == "" || b.OwnerAccountID == ownerAccountID
	})
}

// BucketStats returns the count and total size of active objects in a bucket
// by reading the maintained counter in O(1). A missing entry returns (0, 0, nil).
func (db *DB) BucketStats(bucketID string) (count int64, totalSize int64, err error) {
	err = db.bolt.View(func(tx *bolt.Tx) error {
		sys := tx.Bucket(bucketSys)
		if sys == nil {
			return nil
		}
		stats := sys.Bucket(sysBucketStats)
		if stats == nil {
			return nil
		}
		raw := stats.Get([]byte(bucketID))
		if raw == nil {
			return nil
		}
		c, s, ok := decodeBucketStatsEntry(raw)
		if !ok {
			return fmt.Errorf("meta: corrupt bucket_stats entry for %q", bucketID)
		}
		count = c
		totalSize = s
		return nil
	})
	return count, totalSize, err
}

// RebuildBucketStats walks obj:<bucketID> and recomputes the maintained
// counter from active object records.
func (db *DB) RebuildBucketStats(bucketID string) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		var count, totalSize int64
		objBk := tx.Bucket(objectsBucketName(bucketID))
		if objBk != nil {
			if err := objBk.ForEach(func(k, v []byte) error {
				var obj Object
				// decodeObject, never json.Unmarshal: it understands both the
				// gob envelope and legacy JSON records, and a JSON-only decode
				// would skip every gob record and rebuild stats as (0,0).
				if err := decodeObject(v, &obj); err != nil {
					db.reportDecodeFailure(objectsBucketName(bucketID), string(k), err)
					return nil // skip corrupt entries
				}
				if obj.State != "active" {
					return nil
				}
				count++
				totalSize += obj.SizeBytes
				return nil
			}); err != nil {
				return fmt.Errorf("meta: rebuild bucket_stats walk: %w", err)
			}
		}
		stats := tx.Bucket(bucketSys).Bucket(sysBucketStats)
		if stats == nil {
			return errors.New("meta: sys/bucket_stats bucket missing")
		}
		if err := stats.Put([]byte(bucketID), encodeBucketStatsEntry(count, totalSize)); err != nil {
			return fmt.Errorf("meta: write bucket_stats: %w", err)
		}
		return nil
	})
}

// RebuildAllBucketStatsIfMissing iterates every bucket and rebuilds the
// maintained stats entry only for those whose counter is absent. Existing
// entries (including zero-valued ones) are left untouched.
func (db *DB) RebuildAllBucketStatsIfMissing() error {
	var missing []string
	err := db.bolt.View(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketBuckets)
		if bk == nil {
			return nil
		}
		stats := tx.Bucket(bucketSys).Bucket(sysBucketStats)
		if stats == nil {
			return errors.New("meta: sys/bucket_stats bucket missing")
		}
		return bk.ForEach(func(k, v []byte) error {
			var b Bucket
			if err := jsonv2.Unmarshal(v, &b, jsonx.Wire); err != nil {
				db.reportDecodeFailure(bucketBuckets, string(k), err)
				return nil
			}
			if stats.Get([]byte(b.ID)) == nil {
				missing = append(missing, b.ID)
			}
			return nil
		})
	})
	if err != nil {
		return err
	}
	for _, id := range missing {
		if err := db.RebuildBucketStats(id); err != nil {
			return err
		}
	}
	return nil
}

// UpdateBucketPolicy updates the policy JSON for a bucket.
//
// A non-nil policy has to be syntactically valid JSON; an empty-but-non-nil
// one is rejected here, before the transaction, so the error is attributable to
// the caller instead of being persisted as "no policy".
func (db *DB) UpdateBucketPolicy(name string, policy jsontext.Value) error {
	if policy != nil && !policy.IsValid() {
		return fmt.Errorf("meta: %w", ErrInvalidBucketPolicy)
	}
	err := db.updateRecord(bucketBuckets, name, ErrBucketNotFound, func(b *Bucket) error {
		b.PolicyJSON = policy
		return nil
	})
	if err == nil {
		db.fireBucketInvalidate(name)
	}
	return err
}

// UpdateBucketVisibility switches a bucket between private and public-read.
//
// Anything else is refused rather than stored: an unrecognised value reads as
// "not public-read" everywhere it is compared, so writing it would look like a
// change that took effect and behave like no change at all. CreateBucket leaves
// every bucket private, and this is the only way out of that.
func (db *DB) UpdateBucketVisibility(name, visibility string) error {
	if !ValidVisibility(visibility) {
		return fmt.Errorf("meta: %w, got %q", ErrInvalidVisibility, visibility)
	}
	err := db.updateRecord(bucketBuckets, name, ErrBucketNotFound, func(b *Bucket) error {
		b.Visibility = visibility
		return nil
	})
	if err == nil {
		db.fireBucketInvalidate(name)
	}
	return err
}
