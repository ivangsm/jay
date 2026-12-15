package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ivangsm/jay/meta"
	"golang.org/x/time/rate"
)

// errInvalidLocationRef is returned when a location ref contains path traversal
// sequences, null bytes, or resolves outside the data directory.
var errInvalidLocationRef = errors.New("store: invalid location ref")

// safeJoin joins parts under the data directory and returns the absolute path,
// rejecting null bytes, ".." components, and anything that would resolve
// outside the data dir.
//
// The path it returns is the exact path it checked. That is the point: the
// check and the construction must not be two separate steps, because a caller
// that re-joins afterwards gets a path that merely looks like the validated
// one and is not. Everything in this package that touches the filesystem with
// an externally supplied component goes through here.
func (s *Store) safeJoin(parts ...string) (string, error) {
	for _, part := range parts {
		if strings.ContainsRune(part, 0) || strings.Contains(part, "..") {
			return "", errInvalidLocationRef
		}
	}
	root := filepath.Clean(s.dataDir)
	joined := filepath.Join(append([]string{root}, parts...)...)
	if !strings.HasPrefix(joined, root+string(filepath.Separator)) {
		return "", errInvalidLocationRef
	}
	return joined, nil
}

// SafePath validates locationRef and returns the absolute path. Use this
// whenever locationRef originates from untrusted or externally-stored input.
func (s *Store) SafePath(locationRef string) (string, error) {
	return s.safeJoin(locationRef)
}

// bucketDir returns the absolute path to a bucket's directory.
func (s *Store) bucketDir(bucketID string) (string, error) {
	return s.safeJoin("buckets", bucketID)
}

// BucketObjectsDir returns the absolute path to a bucket's objects directory.
// Callers that only need to walk a bucket's directory tree should use this
// instead of constructing paths manually.
func (s *Store) BucketObjectsDir(bucketID string) (string, error) {
	return s.safeJoin("buckets", bucketID, "objects")
}

// Store manages physical object files on the filesystem.
type Store struct {
	dataDir string

	// fsyncErrorHook is invoked (nil-safe) whenever an fsync call fails
	// anywhere in the store. Used to increment the FsyncFailures metric.
	fsyncHookMu    sync.RWMutex
	fsyncErrorHook func(err error)
}

// New creates a Store and ensures the required directory structure exists.
func New(dataDir string) (*Store, error) {
	for _, sub := range []string{"buckets", "quarantine", "tmp", "meta", "backups"} {
		if err := os.MkdirAll(filepath.Join(dataDir, sub), 0o755); err != nil {
			return nil, fmt.Errorf("store: create %s: %w", sub, err)
		}
	}
	return &Store{dataDir: dataDir}, nil
}

// SetFsyncErrorHook registers a callback invoked after any fsync failure in
// the store. Safe to call with nil to clear. Callers typically wire this to
// a metrics counter.
func (s *Store) SetFsyncErrorHook(fn func(err error)) {
	s.fsyncHookMu.Lock()
	s.fsyncErrorHook = fn
	s.fsyncHookMu.Unlock()
}

// reportFsyncErr invokes the fsync hook if set. Non-blocking, nil-safe.
func (s *Store) reportFsyncErr(err error) {
	if s == nil || err == nil {
		return
	}
	s.fsyncHookMu.RLock()
	fn := s.fsyncErrorHook
	s.fsyncHookMu.RUnlock()
	if fn != nil {
		fn(err)
	}
}

// mkdirAllDurable creates targetDir (and any missing parent directories) and
// fsyncs every newly created directory from the deepest one up to the first
// pre-existing ancestor (inclusive), bounded by s.dataDir.
func (s *Store) mkdirAllDurable(targetDir string) error {
	cleanTarget := filepath.Clean(targetDir)
	if _, err := os.Stat(cleanTarget); err == nil {
		return nil
	}

	root := filepath.Clean(s.dataDir)
	var dirsToSync []string
	cur := cleanTarget
	for {
		_, err := os.Stat(cur)
		dirsToSync = append(dirsToSync, cur)
		if err == nil {
			break
		}
		if cur == root {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		if root != "." && !strings.HasPrefix(parent, root+string(filepath.Separator)) && parent != root {
			break
		}
		cur = parent
	}

	if err := os.MkdirAll(cleanTarget, 0o755); err != nil {
		return err
	}

	for _, dir := range dirsToSync {
		if err := fsyncDir(dir); err != nil {
			s.reportFsyncErr(err)
			return err
		}
	}
	return nil
}

// ObjectPath returns the relative location_ref for a given bucket and object ID.
// Uses two-level hash directory: <bucket-id>/objects/<id[0:2]>/<id[2:4]>/<id>
func ObjectPath(bucketID, objectID string) string {
	return filepath.Join("buckets", bucketID, "objects", objectID[:2], objectID[2:4], objectID)
}

// absPath returns the absolute path for a location_ref without validation.
// Only use this for internally-constructed refs. Use SafePath for any input
// that originated outside the store package.
func (s *Store) absPath(locationRef string) string {
	return filepath.Join(s.dataDir, locationRef)
}

// WriteVerifier is the last chance to refuse a write. It runs after the bytes
// are on disk and fsynced, and BEFORE the temp file is renamed into the object
// tree — so returning an error leaves nothing behind: the deferred cleanup
// removes the temp file, no path under buckets/ is ever created, and the caller
// never gets a locationRef to commit metadata for.
//
// It is given the SHA-256 (hex) and the size of what actually arrived. Any
// other digest the caller wanted (an ETag's MD5, a client-declared CRC) has
// already been fed by the same reader, so it can be checked here too.
//
// Verifying after WriteObject returns does not work: a real object would sit
// on disk until deleted, and a crash in that window hands recovery/ an orphan
// to quarantine over an upload that was refused.
type WriteVerifier func(sha256Hex string, size int64) error

// WriteObject streams body to a temp file, computes SHA-256, then atomically
// moves it to its final location. Returns checksum, size, and locationRef.
//
// Equivalent to WriteObjectVerified with no verifier.
func (s *Store) WriteObject(bucketID, objectID string, body io.Reader) (checksum string, size int64, locationRef string, err error) {
	return s.WriteObjectVerified(bucketID, objectID, body, nil)
}

// WriteObjectVerified behaves like WriteObject but calls verify (when non-nil)
// between the fsync and the rename. See WriteVerifier.
//
// The sequence ensures durability:
//  1. Write to temp file (.writing suffix so GC can identify in-flight writes)
//  2. fsync temp file
//  3. verify — an error here aborts, and nothing reaches the object tree
//  4. Rename directly to final path
//  5. fsync parent directory
func (s *Store) WriteObjectVerified(bucketID, objectID string, body io.Reader, verify WriteVerifier) (checksum string, size int64, locationRef string, err error) {
	// Create temp file in same filesystem for atomic rename.
	// The .writing suffix signals to GC that this file is actively being written.
	tmpFile, err := os.CreateTemp(filepath.Join(s.dataDir, "tmp"), "jay-upload-*.writing")
	if err != nil {
		return "", 0, "", fmt.Errorf("store: create temp: %w", err)
	}
	tmpPath := tmpFile.Name()

	// Cleanup on error
	defer func() {
		if err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	// Stream body through SHA-256 hasher
	h := sha256.New()
	tee := io.TeeReader(body, h)
	size, err = io.Copy(tmpFile, tee)
	if err != nil {
		return "", 0, "", fmt.Errorf("store: write temp: %w", err)
	}

	// fsync the temp file
	if err = tmpFile.Sync(); err != nil {
		s.reportFsyncErr(err)
		return "", 0, "", fmt.Errorf("store: fsync temp: %w", err)
	}
	if err = tmpFile.Close(); err != nil {
		return "", 0, "", fmt.Errorf("store: close temp: %w", err)
	}

	checksum = hex.EncodeToString(h.Sum(nil))

	// Refuse before the rename, not after: at this point the bytes are still a
	// temp file nothing points at, and the deferred cleanup above removes it.
	if verify != nil {
		if err = verify(checksum, size); err != nil {
			return "", 0, "", err
		}
	}

	locationRef = ObjectPath(bucketID, objectID)
	finalPath := s.absPath(locationRef)

	// Ensure parent directory exists durably
	parentDir := filepath.Dir(finalPath)
	if err = s.mkdirAllDurable(parentDir); err != nil {
		return "", 0, "", fmt.Errorf("store: mkdir: %w", err)
	}

	// Atomic rename directly from the .writing temp to the final path.
	if err = os.Rename(tmpPath, finalPath); err != nil {
		return "", 0, "", fmt.Errorf("store: rename: %w", err)
	}
	tmpPath = finalPath

	// fsync parent directory to make the rename durable
	if err = fsyncDir(parentDir); err != nil {
		s.reportFsyncErr(err)
		return "", 0, "", fmt.Errorf("store: fsync dir: %w", err)
	}

	return checksum, size, locationRef, nil
}

// ReadObject opens the file at locationRef for reading. Caller must close it.
func (s *Store) ReadObject(locationRef string) (*os.File, error) {
	p, err := s.SafePath(locationRef)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	return f, nil
}

// DeleteObject removes the physical file at locationRef.
func (s *Store) DeleteObject(locationRef string) error {
	p, err := s.SafePath(locationRef)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("store: delete: %w", err)
	}
	return nil
}

// Quarantine moves a file from its location to the quarantine directory.
// See QuarantineWithRef for destination naming and durability guarantees.
func (s *Store) Quarantine(locationRef string) error {
	_, err := s.QuarantineWithRef(locationRef)
	return err
}

// QuarantineWithRef moves a file from locationRef into quarantine/ and returns
// its relative quarantineRef (e.g. "quarantine/<flat>.<nanos>").
//
// The destination name is derived from the FULL locationRef (path separators
// flattened) plus a nanosecond suffix, not from its basename: multipart parts
// are named "part-00001" under every upload, so a basename-only destination
// would silently clobber a previously quarantined part from another upload.
// The quarantine directory is fsync'd after the rename so the entry survives
// a crash — quarantined files are forensic evidence of corruption.
func (s *Store) QuarantineWithRef(locationRef string) (string, error) {
	src, err := s.SafePath(locationRef)
	if err != nil {
		return "", err
	}
	qdir := filepath.Join(s.dataDir, "quarantine")
	if err := os.MkdirAll(qdir, 0o755); err != nil {
		return "", fmt.Errorf("store: quarantine: create dir: %w", err)
	}

	flat := strings.ReplaceAll(filepath.ToSlash(filepath.Clean(locationRef)), "/", "_")
	name := fmt.Sprintf("%s.%d", flat, time.Now().UnixNano())
	dst := filepath.Join(qdir, name)
	// Nanosecond timestamps can still collide under a parallel scrub; probe
	// for a free name rather than overwrite existing evidence.
	for i := 1; ; i++ {
		if _, statErr := os.Lstat(dst); os.IsNotExist(statErr) {
			break
		}
		name = fmt.Sprintf("%s.%d-%d", flat, time.Now().UnixNano(), i)
		dst = filepath.Join(qdir, name)
	}

	if err := os.Rename(src, dst); err != nil {
		return "", fmt.Errorf("store: quarantine: %w", err)
	}
	if err := fsyncDir(qdir); err != nil {
		s.reportFsyncErr(err)
		return "", fmt.Errorf("store: quarantine: fsync dir: %w", err)
	}
	return filepath.Join("quarantine", name), nil
}

// RestoreFromQuarantine moves a quarantined file at quarantineRef (must resolve
// under quarantine/) back to locationRef (must resolve under buckets/*/objects/).
// Parent directories are created durably before the rename and directories are
// fsynced afterwards. Falls back to copy+rename if src and dst span devices.
func (s *Store) RestoreFromQuarantine(quarantineRef, locationRef string) error {
	src, err := s.SafePath(quarantineRef)
	if err != nil {
		return err
	}
	qRoot := filepath.Join(filepath.Clean(s.dataDir), "quarantine") + string(filepath.Separator)
	if !strings.HasPrefix(src, qRoot) {
		return errInvalidLocationRef
	}

	dst, err := s.SafePath(locationRef)
	if err != nil {
		return err
	}
	bRoot := filepath.Join(filepath.Clean(s.dataDir), "buckets") + string(filepath.Separator)
	if !strings.HasPrefix(dst, bRoot) {
		return errInvalidLocationRef
	}
	relBucket := strings.TrimPrefix(dst, bRoot)
	parts := strings.Split(relBucket, string(filepath.Separator))
	if len(parts) < 3 || parts[0] == "" || parts[1] != "objects" || parts[2] == "" {
		return errInvalidLocationRef
	}

	info, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("store: restore from quarantine: stat: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("store: restore from quarantine: %w", errInvalidLocationRef)
	}

	parentDir := filepath.Dir(dst)
	if err := s.mkdirAllDurable(parentDir); err != nil {
		return fmt.Errorf("store: restore from quarantine: mkdir: %w", err)
	}

	if err := os.Rename(src, dst); err != nil {
		if !errors.Is(err, syscall.EXDEV) {
			return fmt.Errorf("store: restore from quarantine: rename: %w", err)
		}
		if cerr := s.copyFileAndRemoveSrc(src, dst, parentDir); cerr != nil {
			return fmt.Errorf("store: restore from quarantine: %w", cerr)
		}
	}

	if err := fsyncDir(parentDir); err != nil {
		s.reportFsyncErr(err)
		return fmt.Errorf("store: restore from quarantine: fsync dst dir: %w", err)
	}
	if err := fsyncDir(filepath.Dir(src)); err != nil {
		s.reportFsyncErr(err)
		return fmt.Errorf("store: restore from quarantine: fsync src dir: %w", err)
	}
	return nil
}

func (s *Store) copyFileAndRemoveSrc(src, dst, dstDir string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	tmpFile, err := os.CreateTemp(dstDir, ".restore-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer func() {
		if err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err = io.Copy(tmpFile, in); err != nil {
		return err
	}
	if err = tmpFile.Sync(); err != nil {
		s.reportFsyncErr(err)
		return err
	}
	if err = tmpFile.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpPath, dst); err != nil {
		return err
	}
	tmpPath = dst
	return os.Remove(src)
}

// CleanTmp removes all files in the tmp directory. Best-effort: an error on
// one entry is logged and the remaining entries are still attempted. Returns
// the count of files actually removed and the first error observed (if any).
func (s *Store) CleanTmp() (int, error) {
	tmpDir := filepath.Join(s.dataDir, "tmp")
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return 0, fmt.Errorf("store: read tmp: %w", err)
	}
	count := 0
	var firstErr error
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(tmpDir, e.Name())
		if rerr := os.Remove(path); rerr != nil {
			slog.Warn("store: clean tmp entry", "file", e.Name(), "err", rerr)
			if firstErr == nil {
				firstErr = fmt.Errorf("store: clean tmp: %w", rerr)
			}
			continue
		}
		count++
	}
	return count, firstErr
}

// EnsureBucketDir creates the objects directory for a bucket and fsyncs the
// parent to ensure the directory entry is durable.
func (s *Store) EnsureBucketDir(bucketID string) error {
	objectsDir, err := s.BucketObjectsDir(bucketID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(objectsDir, 0o755); err != nil {
		return err
	}
	dir, err := s.bucketDir(bucketID)
	if err != nil {
		return err
	}
	if err := fsyncDir(dir); err != nil {
		s.reportFsyncErr(err)
		return err
	}
	return nil
}

// RemoveBucketDir removes the bucket's directory tree. Only call after confirming no objects remain.
func (s *Store) RemoveBucketDir(bucketID string) error {
	dir, err := s.bucketDir(bucketID)
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// VerifyChecksum reads the file at locationRef and returns whether its SHA-256
// matches expected. Uses a 1 MiB read buffer to reduce syscall overhead on
// large objects.
func (s *Store) VerifyChecksum(locationRef, expected string) (bool, string, error) {
	return s.VerifyChecksumRateLimited(locationRef, expected, nil)
}

// VerifyChecksumRateLimited behaves like VerifyChecksum but throttles read
// bandwidth via limiter. If limiter is nil the read is unbounded.
// The limiter's burst size must be >= the chunk size (1 MiB); callers that
// construct the limiter should size the burst accordingly.
func (s *Store) VerifyChecksumRateLimited(locationRef, expected string, limiter *rate.Limiter) (bool, string, error) {
	return s.VerifyChecksumRateLimitedCtx(context.Background(), locationRef, expected, limiter)
}

// VerifyChecksumRateLimitedCtx behaves like VerifyChecksumRateLimited and
// honors ctx cancellation before each read and during rate-limiter waits.
func (s *Store) VerifyChecksumRateLimitedCtx(ctx context.Context, locationRef, expected string, limiter *rate.Limiter) (bool, string, error) {
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	p, err := s.SafePath(locationRef)
	if err != nil {
		return false, "", err
	}
	f, err := os.Open(p)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = f.Close() }()

	const chunkSize = 1 << 20 // 1 MiB
	h := sha256.New()
	scratch := make([]byte, chunkSize)

	for {
		if err := ctx.Err(); err != nil {
			return false, "", err
		}
		n, rerr := f.Read(scratch)
		if n > 0 {
			if limiter != nil {
				if werr := limiter.WaitN(ctx, n); werr != nil {
					return false, "", werr
				}
			}
			if _, werr := h.Write(scratch[:n]); werr != nil {
				return false, "", werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return false, "", rerr
		}
	}

	actual := hex.EncodeToString(h.Sum(nil))
	return actual == expected, actual, nil
}

// ListBucketFiles walks the bucket's objects directory and returns all object file paths (relative).
func (s *Store) ListBucketFiles(bucketID string) ([]string, error) {
	root, err := s.BucketObjectsDir(bucketID)
	if err != nil {
		return nil, err
	}
	var files []string
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			rel, rerr := filepath.Rel(s.dataDir, path)
			if rerr != nil {
				return fmt.Errorf("store: list bucket files: rel path %q: %w", path, rerr)
			}
			files = append(files, rel)
		}
		return nil
	})
	if os.IsNotExist(err) {
		return nil, nil
	}
	return files, err
}

// Cleanup safely removes the file at locationRef, logging but not propagating
// errors. It is intended for best-effort cleanup when a subsequent operation
// (e.g. metadata commit) fails after a successful write.
func (s *Store) Cleanup(locationRef string) {
	if err := s.DeleteObject(locationRef); err != nil {
		slog.Warn("store: cleanup failed", "location", locationRef, "err", err)
	}
}

// DataDir returns the root data directory.
func (s *Store) DataDir() string {
	return s.dataDir
}

// ObjectExists checks if a physical object file exists at the location ref
// within this store. A ref that does not validate is reported as missing: it
// names nothing this store owns, so no Stat outside the data dir is worth
// issuing to find that out.
func (s *Store) ObjectExists(obj *meta.Object) bool {
	p, err := s.SafePath(obj.LocationRef)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// fsyncDir fsyncs a directory to ensure rename/unlink operations are durable.
// Note: On macOS, directory fsync is a no-op. Full durability guarantees
// only apply on Linux with ext4/xfs filesystems.
func fsyncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
