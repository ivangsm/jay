package meta

import (
	"bytes"
	"cmp"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ivangsm/jay/internal/jsonx"
	bolt "go.etcd.io/bbolt"
)

// MaxMultipartParts caps how many parts one multipart upload may have, matching
// the S3 limit clients already code against.
const MaxMultipartParts = 10000

// Sentinel errors for multipart uploads. An unknown upload id either never
// existed or was already reclaimed by the GC as abandoned; the two are
// indistinguishable to a caller, and deliberately so.
var (
	bucketMultipart      = []byte("multipart")
	bucketMultipartParts = []byte("multipart_parts")
	ErrUploadNotFound    = errors.New("upload not found")
	ErrUploadNotActive   = errors.New("upload is not active")
	ErrInvalidPartNumber = errors.New("part number must be between 1 and 10000")
	ErrTooManyParts      = errors.New("upload exceeds maximum number of parts (10000)")
)

func multipartPartPrefix(uploadID string) []byte {
	return []byte(uploadID + "/")
}

func multipartPartKey(uploadID string, partNumber int) []byte {
	return fmt.Appendf(nil, "%s/%05d", uploadID, partNumber)
}

func loadUploadPartsTx(tx *bolt.Tx, uploadID string, legacy []MultipartPart) ([]MultipartPart, error) {
	var parts []MultipartPart
	var seen map[int]bool
	if len(legacy) > 0 {
		seen = make(map[int]bool, len(legacy))
	}
	if bk := tx.Bucket(bucketMultipartParts); bk != nil {
		prefix := multipartPartPrefix(uploadID)
		c := bk.Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var p MultipartPart
			if err := jsonv2.Unmarshal(v, &p, jsonx.Wire); err != nil {
				return nil, fmt.Errorf("meta: decode multipart part %s: %w", k, err)
			}
			parts = append(parts, p)
			if seen != nil {
				seen[p.PartNumber] = true
			}
		}
	}
	for _, lp := range legacy {
		if seen == nil || !seen[lp.PartNumber] {
			parts = append(parts, lp)
			if seen != nil {
				seen[lp.PartNumber] = true
			}
		}
	}
	if len(parts) > 1 {
		slices.SortFunc(parts, func(a, b MultipartPart) int {
			return cmp.Compare(a.PartNumber, b.PartNumber)
		})
	}
	return parts, nil
}

func deleteUploadPartsTx(tx *bolt.Tx, uploadID string) error {
	bk := tx.Bucket(bucketMultipartParts)
	if bk == nil {
		return nil
	}
	prefix := multipartPartPrefix(uploadID)
	var keys [][]byte
	c := bk.Cursor()
	for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
		keys = append(keys, append([]byte(nil), k...))
	}
	for _, k := range keys {
		if err := bk.Delete(k); err != nil {
			return fmt.Errorf("meta: delete multipart part %s: %w", k, err)
		}
	}
	return nil
}

// CreateMultipartUpload starts a new multipart upload.
//
// The multipart bbolt bucket is created once by bootstrap() at Open time, so
// this path opens a single write transaction, with no CreateBucketIfNotExists.
func (db *DB) CreateMultipartUpload(upload *MultipartUpload) error {
	if upload.CreatedAt.IsZero() {
		upload.CreatedAt = time.Now().UTC()
	}
	if upload.UpdatedAt.IsZero() {
		upload.UpdatedAt = upload.CreatedAt
	}
	if upload.State == "" {
		upload.State = "initiated"
	}

	return db.bolt.Update(func(tx *bolt.Tx) error {
		// Defensive: bootstrap() creates these buckets, but a DB handle built
		// outside Open() (e.g. a hand-rolled test fixture) may not have them.
		if tx.Bucket(bucketMultipart) == nil {
			if _, err := tx.CreateBucketIfNotExists(bucketMultipart); err != nil {
				return fmt.Errorf("meta: create multipart bucket: %w", err)
			}
		}
		if tx.Bucket(bucketMultipartParts) == nil {
			if _, err := tx.CreateBucketIfNotExists(bucketMultipartParts); err != nil {
				return fmt.Errorf("meta: create multipart_parts bucket: %w", err)
			}
		}
		return putRecordTx(tx, bucketMultipart, []byte(upload.UploadID), upload)
	})
}

// GetMultipartUpload retrieves a multipart upload by ID.
func (db *DB) GetMultipartUpload(uploadID string) (*MultipartUpload, error) {
	var out *MultipartUpload
	err := db.bolt.View(func(tx *bolt.Tx) error {
		u, err := getRecordTx[MultipartUpload](tx, bucketMultipart, []byte(uploadID), ErrUploadNotFound)
		if err != nil {
			return err
		}
		parts, err := loadUploadPartsTx(tx, uploadID, u.Parts)
		if err != nil {
			return err
		}
		u.Parts = parts
		out = u
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AddMultipartPart adds or replaces a part in a multipart upload.
func (db *DB) AddMultipartPart(uploadID string, part MultipartPart) error {
	_, _, err := db.AddMultipartPartReplacing(uploadID, part)
	return err
}

// AddMultipartPartReplacing adds or replaces a part in a multipart upload,
// updating upload.UpdatedAt. When an existing part with the same PartNumber is
// replaced, it returns the replaced part's Token and replaced=true so the caller
// can delete the superseded file on disk after the metadata commit.
func (db *DB) AddMultipartPartReplacing(uploadID string, part MultipartPart) (replacedToken string, replaced bool, err error) {
	if part.PartNumber < 1 || part.PartNumber > MaxMultipartParts {
		return "", false, ErrInvalidPartNumber
	}

	err = db.bolt.Update(func(tx *bolt.Tx) error {
		upload, err := getRecordTx[MultipartUpload](tx, bucketMultipart, []byte(uploadID), ErrUploadNotFound)
		if err != nil {
			return err
		}
		if upload.State != "initiated" && upload.State != "active" {
			return ErrUploadNotActive
		}

		partsBk := tx.Bucket(bucketMultipartParts)
		if partsBk == nil {
			partsBk, err = tx.CreateBucketIfNotExists(bucketMultipartParts)
			if err != nil {
				return fmt.Errorf("meta: create multipart_parts bucket: %w", err)
			}
		}

		// Transparently migrate any legacy inline parts out of the upload record.
		if len(upload.Parts) > 0 {
			for i := range upload.Parts {
				lp := &upload.Parts[i]
				lk := multipartPartKey(uploadID, lp.PartNumber)
				if partsBk.Get(lk) == nil {
					raw, merr := jsonv2.Marshal(lp, jsonx.Wire)
					if merr != nil {
						return fmt.Errorf("meta: encode legacy part %d: %w", lp.PartNumber, merr)
					}
					if perr := partsBk.Put(lk, raw); perr != nil {
						return perr
					}
				}
			}
			upload.Parts = nil
		}

		partKey := multipartPartKey(uploadID, part.PartNumber)
		if existingRaw := partsBk.Get(partKey); existingRaw != nil {
			var existing MultipartPart
			if uerr := jsonv2.Unmarshal(existingRaw, &existing, jsonx.Wire); uerr != nil {
				return fmt.Errorf("meta: decode multipart part %d: %w", part.PartNumber, uerr)
			}
			replacedToken = existing.Token
			replaced = true
		}

		partData, merr := jsonv2.Marshal(&part, jsonx.Wire)
		if merr != nil {
			return fmt.Errorf("meta: encode multipart part %d: %w", part.PartNumber, merr)
		}
		if perr := partsBk.Put(partKey, partData); perr != nil {
			return perr
		}

		upload.UpdatedAt = time.Now().UTC()
		return putRecordTx(tx, bucketMultipart, []byte(uploadID), upload)
	})
	if err != nil {
		return "", false, err
	}
	return replacedToken, replaced, nil
}

// BeginCompleteMultipartUpload atomically checks that the upload exists and is
// active (not already completing/completed/aborted), transitions it to
// "completing", and returns the upload along with its parts sorted by part number.
func (db *DB) BeginCompleteMultipartUpload(uploadID string) (*MultipartUpload, []MultipartPart, error) {
	var (
		out   *MultipartUpload
		parts []MultipartPart
	)
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		upload, err := getRecordTx[MultipartUpload](tx, bucketMultipart, []byte(uploadID), ErrUploadNotFound)
		if err != nil {
			return err
		}
		if upload.State != "initiated" && upload.State != "active" {
			return ErrUploadNotActive
		}
		loaded, err := loadUploadPartsTx(tx, uploadID, upload.Parts)
		if err != nil {
			return err
		}
		upload.State = "completing"
		upload.UpdatedAt = time.Now().UTC()
		if err := putRecordTx(tx, bucketMultipart, []byte(uploadID), upload); err != nil {
			return err
		}
		parts = slices.Clone(loaded)
		copyUpload := *upload
		copyUpload.Parts = slices.Clone(loaded)
		out = &copyUpload
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, parts, nil
}

// AbortCompletingMultipartUpload reverts an upload's state from "completing"
// back to "initiated" so a failed assembly can be retried.
func (db *DB) AbortCompletingMultipartUpload(uploadID string) error {
	return db.updateRecord(bucketMultipart, uploadID, ErrUploadNotFound, func(upload *MultipartUpload) error {
		if upload.State != "completing" {
			return ErrUploadNotActive
		}
		upload.State = "initiated"
		upload.UpdatedAt = time.Now().UTC()
		return nil
	})
}

// CompleteMultipartUpload validates the requested parts and returns the sorted
// part set without mutating upload state. Callers must assemble and commit the
// final object before marking/deleting the upload, so failed assembly remains
// retryable.
func (db *DB) CompleteMultipartUpload(uploadID string, partNumbers []int) (*MultipartUpload, error) {
	upload, err := db.GetMultipartUpload(uploadID)
	if err != nil {
		return nil, err
	}
	if upload.State != "initiated" {
		return nil, ErrUploadNotActive
	}

	// Validate part numbers are in valid range
	for _, pn := range partNumbers {
		if pn < 1 || pn > MaxMultipartParts {
			return nil, fmt.Errorf("invalid part number %d", pn)
		}
	}

	// Validate all requested parts exist
	stored := make(map[int]bool, len(upload.Parts))
	for _, p := range upload.Parts {
		stored[p.PartNumber] = true
	}
	requested := make(map[int]bool, len(partNumbers))
	for _, pn := range partNumbers {
		if !stored[pn] {
			return nil, fmt.Errorf("part %d not found", pn)
		}
		requested[pn] = true
	}

	// Filter to only requested parts, sorted
	var finalParts []MultipartPart
	for _, p := range upload.Parts {
		if requested[p.PartNumber] {
			finalParts = append(finalParts, p)
		}
	}
	slices.SortFunc(finalParts, func(a, b MultipartPart) int {
		return cmp.Compare(a.PartNumber, b.PartNumber)
	})

	upload.Parts = finalParts
	return upload, nil
}

// MarkMultipartUploadCompleted marks a multipart upload as completed after
// the final object has been durably committed.
func (db *DB) MarkMultipartUploadCompleted(uploadID string) error {
	return db.updateRecord(bucketMultipart, uploadID, ErrUploadNotFound, func(upload *MultipartUpload) error {
		if upload.State != "initiated" && upload.State != "active" && upload.State != "completing" {
			return ErrUploadNotActive
		}
		upload.State = "completed"
		upload.UpdatedAt = time.Now().UTC()
		return nil
	})
}

// AbortMultipartUpload marks the upload as aborted.
//
// Only an upload still in the "initiated" state can be aborted. Any other
// state returns ErrUploadNotActive, which transports map to S3's NoSuchUpload:
// marking a completed upload aborted would let the caller delete the parts of
// an object already committed.
func (db *DB) AbortMultipartUpload(uploadID string) (*MultipartUpload, error) {
	var aborted *MultipartUpload
	err := db.updateRecord(bucketMultipart, uploadID, ErrUploadNotFound, func(upload *MultipartUpload) error {
		if upload.State != "initiated" && upload.State != "active" {
			return ErrUploadNotActive
		}
		upload.State = "aborted"
		upload.UpdatedAt = time.Now().UTC()
		aborted = upload
		return nil
	})
	if err != nil {
		return nil, err
	}
	return aborted, nil
}

// ListMultipartUploads returns active uploads for a bucket.
func (db *DB) ListMultipartUploads(bucketID string) ([]MultipartUpload, error) {
	var out []MultipartUpload
	err := db.bolt.View(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketMultipart)
		if bk == nil {
			return nil
		}
		return bk.ForEach(func(k, v []byte) error {
			var u MultipartUpload
			if err := jsonv2.Unmarshal(v, &u, jsonx.Wire); err != nil {
				db.reportDecodeFailure(bucketMultipart, string(k), err)
				return nil
			}
			if u.BucketID == bucketID && (u.State == "initiated" || u.State == "active") {
				parts, err := loadUploadPartsTx(tx, u.UploadID, u.Parts)
				if err != nil {
					return err
				}
				u.Parts = parts
				out = append(out, u)
			}
			return nil
		})
	})
	return out, err
}

func isUploadExpired(u *MultipartUpload, cutoff time.Time) (expiredActive, expiredTerminal bool) {
	lastActivity := u.CreatedAt
	if !u.UpdatedAt.IsZero() {
		lastActivity = u.UpdatedAt
	}
	if !lastActivity.Before(cutoff) {
		return false, false
	}
	switch u.State {
	case "initiated", "active", "completing":
		return true, false
	case "completed", "aborted":
		return false, true
	default:
		return false, false
	}
}

var errStopScan = errors.New("stop scan")

// CleanupExpiredUploads removes uploads older than maxAge, using UpdatedAt
// (falling back to CreatedAt when UpdatedAt is zero) so long-running active
// uploads are not expired while still receiving parts.
func (db *DB) CleanupExpiredUploads(maxAge time.Duration) ([]MultipartUpload, error) {
	cutoff := time.Now().Add(-maxAge)

	var hasExpired bool
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketMultipart)
		if bk == nil {
			return nil
		}
		err := bk.ForEach(func(k, v []byte) error {
			var u MultipartUpload
			if err := jsonv2.Unmarshal(v, &u, jsonx.Wire); err != nil {
				db.reportDecodeFailure(bucketMultipart, string(k), err)
				return nil
			}
			active, terminal := isUploadExpired(&u, cutoff)
			if active || terminal {
				hasExpired = true
				return errStopScan
			}
			return nil
		})
		if errors.Is(err, errStopScan) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("scan multipart uploads: %w", err)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if !hasExpired {
		return nil, nil
	}

	var expired []MultipartUpload
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketMultipart)
		if bk == nil {
			return nil
		}
		var toDelete [][]byte
		var deletePartsFor []string
		if err := bk.ForEach(func(k, v []byte) error {
			var u MultipartUpload
			if err := jsonv2.Unmarshal(v, &u, jsonx.Wire); err != nil {
				db.reportDecodeFailure(bucketMultipart, string(k), err)
				return nil
			}
			active, terminal := isUploadExpired(&u, cutoff)
			if active {
				parts, perr := loadUploadPartsTx(tx, u.UploadID, u.Parts)
				if perr != nil {
					return perr
				}
				u.Parts = parts
				expired = append(expired, u)
				toDelete = append(toDelete, append([]byte{}, k...))
				deletePartsFor = append(deletePartsFor, u.UploadID)
			} else if terminal {
				toDelete = append(toDelete, append([]byte{}, k...))
				deletePartsFor = append(deletePartsFor, u.UploadID)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("scan multipart uploads: %w", err)
		}
		for _, k := range toDelete {
			if err := bk.Delete(k); err != nil {
				return fmt.Errorf("delete expired upload: %w", err)
			}
		}
		for _, uid := range deletePartsFor {
			if err := deleteUploadPartsTx(tx, uid); err != nil {
				return err
			}
		}
		return nil
	})
	return expired, err
}

// DeleteMultipartUpload removes a completed/aborted upload record.
func (db *DB) DeleteMultipartUpload(uploadID string) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketMultipart)
		if bk != nil {
			if err := bk.Delete([]byte(uploadID)); err != nil {
				return err
			}
		}
		return deleteUploadPartsTx(tx, uploadID)
	})
}
