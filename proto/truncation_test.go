package proto_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ivangsm/jay/proto"
	"github.com/ivangsm/jay/proto/client"
	"github.com/ivangsm/jay/store"
)

func rawHandshake(t *testing.T, addr, tokenID, secret string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial raw tcp: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	if err := proto.WriteHandshake(conn, tokenID+":"+secret); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	status, err := proto.ReadHandshakeResponse(conn)
	if err != nil {
		t.Fatalf("read handshake response: %v", err)
	}
	if status != proto.HandshakeOK {
		t.Fatalf("handshake status = %d, want %d", status, proto.HandshakeOK)
	}
	return conn
}

func readFrameError(t *testing.T, r io.Reader) (status byte, code string) {
	t.Helper()
	st, _, metaLen, dataLen, err := proto.ReadHeader(r)
	if err != nil {
		t.Fatalf("read response header: %v", err)
	}
	if metaLen > proto.MaxMetaSize {
		t.Fatalf("response meta too large: %d", metaLen)
	}
	var metaBuf []byte
	if metaLen > 0 {
		metaBuf = make([]byte, metaLen)
		if _, err := io.ReadFull(r, metaBuf); err != nil {
			t.Fatalf("read response meta: %v", err)
		}
	}
	if dataLen > 0 {
		if _, err := io.CopyN(io.Discard, r, dataLen); err != nil {
			t.Fatalf("drain response data: %v", err)
		}
	}
	if st != proto.StatusOK && len(metaBuf) > 0 {
		_, c, decErr := proto.DecodeError(metaBuf)
		if decErr == nil {
			code = c
		}
	}
	return st, code
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("expected %s to be empty, found %v", dir, names)
	}
}

func TestTruncatedPutObject_PreservesOriginalAndCleansTmp(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "bkt"); err != nil {
		t.Fatal(err)
	}

	orig := []byte("original-data")
	origSum := sha256.Sum256(orig)
	origSHA := hex.EncodeToString(origSum[:])

	putRes, err := c.PutObject(ctx, "bkt", "obj.txt", bytes.NewReader(orig), int64(len(orig)),
		&client.PutOptions{ContentType: "text/plain"})
	if err != nil {
		t.Fatalf("initial PutObject: %v", err)
	}
	if putRes.ChecksumSHA256 != origSHA {
		t.Fatalf("initial sha256 = %s, want %s", putRes.ChecksumSHA256, origSHA)
	}

	conn := rawHandshake(t, env.addr, env.tokenID, env.secret)
	reqMeta, err := proto.EncodePutObjectRequest("bkt", "obj.txt", "application/octet-stream", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteHeader(conn, proto.OpPutObject, 1, uint32(len(reqMeta)), 100000); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(reqMeta); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(bytes.Repeat([]byte("X"), 1000)); err != nil {
		t.Fatal(err)
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		if err := tcpConn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	} else {
		_ = conn.Close()
	}

	status, code := readFrameError(t, conn)
	if status != proto.StatusBadRequest || code != "IncompleteBody" {
		t.Fatalf("status=%d code=%q, want StatusBadRequest/IncompleteBody", status, code)
	}
	_ = conn.Close()

	info, err := c.HeadObject(ctx, "bkt", "obj.txt")
	if err != nil {
		t.Fatalf("HeadObject after truncated put: %v", err)
	}
	if info.Size != int64(len(orig)) || info.ChecksumSHA256 != origSHA || info.ETag != putRes.ETag {
		t.Fatalf("metadata mutated after truncated put: %+v", info)
	}

	got, err := c.GetObject(ctx, "bkt", "obj.txt")
	if err != nil {
		t.Fatalf("GetObject after truncated put: %v", err)
	}
	defer func() { _ = got.Body.Close() }()
	body, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatalf("ReadAll after truncated put: %v", err)
	}
	if !bytes.Equal(body, orig) {
		t.Fatalf("body = %q, want %q", body, orig)
	}

	assertEmptyDir(t, filepath.Join(env.dir, "tmp"))
}

func TestTruncatedUploadPart_PreservesPriorPartAndCleansTmp(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "bkt"); err != nil {
		t.Fatal(err)
	}
	uploadID, err := c.CreateMultipartUpload(ctx, "bkt", "multi.bin", nil)
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	origPart := []byte("valid-part-1-data")
	origSum := sha256.Sum256(origPart)
	origSHA := hex.EncodeToString(origSum[:])

	origETag, err := c.UploadPart(ctx, "bkt", "multi.bin", uploadID, 1, bytes.NewReader(origPart), int64(len(origPart)))
	if err != nil {
		t.Fatalf("initial UploadPart: %v", err)
	}

	sendTruncatedPart := func(partNum int) {
		t.Helper()
		conn := rawHandshake(t, env.addr, env.tokenID, env.secret)
		reqMeta, err := proto.EncodeUploadPartRequest("bkt", "multi.bin", uploadID, partNum)
		if err != nil {
			t.Fatal(err)
		}
		if err := proto.WriteHeader(conn, proto.OpUploadPart, 1, uint32(len(reqMeta)), 100000); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(reqMeta); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(bytes.Repeat([]byte("P"), 1000)); err != nil {
			t.Fatal(err)
		}
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			if err := tcpConn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}
		status, code := readFrameError(t, conn)
		if status != proto.StatusBadRequest || code != "IncompleteBody" {
			t.Fatalf("part %d: status=%d code=%q, want StatusBadRequest/IncompleteBody", partNum, status, code)
		}
		_ = conn.Close()
	}

	// Re-upload part 1 truncated: prior part 1 metadata and disk bytes must remain intact.
	sendTruncatedPart(1)
	// Upload new part 2 truncated: must not be registered or written to final path.
	sendTruncatedPart(2)

	parts, err := c.ListParts(ctx, "bkt", "multi.bin", uploadID)
	if err != nil {
		t.Fatalf("ListParts: %v", err)
	}
	if len(parts) != 1 {
		t.Fatalf("expected 1 part, got %d (%+v)", len(parts), parts)
	}
	if parts[0].PartNumber != 1 || parts[0].Size != int64(len(origPart)) ||
		parts[0].ETag != origETag || parts[0].ChecksumSHA256 != origSHA {
		t.Fatalf("part 1 mutated: %+v", parts[0])
	}

	up, err := env.db.GetMultipartUpload(uploadID)
	if err != nil {
		t.Fatalf("GetMultipartUpload: %v", err)
	}
	if len(up.Parts) != 1 || up.Parts[0].Token == "" {
		t.Fatalf("expected 1 part with version token, got %+v", up.Parts)
	}
	part1Path, err := store.PartPathVersioned(uploadID, 1, up.Parts[0].Token)
	if err != nil {
		t.Fatalf("PartPathVersioned: %v", err)
	}
	part1Disk, err := os.ReadFile(filepath.Join(env.dir, part1Path))
	if err != nil {
		t.Fatalf("read part 1 on disk: %v", err)
	}
	if !bytes.Equal(part1Disk, origPart) {
		t.Fatalf("part 1 disk content = %q, want %q", part1Disk, origPart)
	}

	partEntries, err := os.ReadDir(filepath.Join(env.dir, "multipart", uploadID))
	if err != nil {
		t.Fatalf("readdir multipart upload dir: %v", err)
	}
	if len(partEntries) != 1 {
		t.Fatalf("expected only part 1 file in upload dir, got %d entries", len(partEntries))
	}

	assertEmptyDir(t, filepath.Join(env.dir, "tmp"))

	// Completing the upload with part 1 still succeeds and yields original bytes.
	if _, err := c.CompleteMultipartUpload(ctx, "bkt", "multi.bin", uploadID, []client.CompletePart{{
		PartNumber: 1,
		ETag:       origETag,
	}}); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	res, err := c.GetObject(ctx, "bkt", "multi.bin")
	if err != nil {
		t.Fatalf("GetObject after complete: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	got, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, origPart) {
		t.Fatalf("assembled object = %q, want %q", got, origPart)
	}
}

func TestTruncatedStoredFile_GetObjectReturnsUnexpectedEOF(t *testing.T) {
	env := setup(t)
	c := dial(t, env)
	ctx := context.Background()

	if _, err := c.CreateBucket(ctx, "bkt"); err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("Z", 8192)
	if _, err := c.PutObject(ctx, "bkt", "corrupt.bin", strings.NewReader(payload), int64(len(payload)), nil); err != nil {
		t.Fatal(err)
	}

	bkt, err := env.db.GetBucket("bkt")
	if err != nil {
		t.Fatal(err)
	}
	obj, err := env.db.GetObjectMeta(bkt.ID, "corrupt.bin")
	if err != nil {
		t.Fatal(err)
	}
	absPath, err := env.store.SafePath(obj.LocationRef)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(absPath, 1000); err != nil {
		t.Fatal(err)
	}

	res, err := c.GetObject(ctx, "bkt", "corrupt.bin")
	if err != nil {
		t.Fatalf("GetObject header: %v", err)
	}
	_, readErr := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if !errors.Is(readErr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF reading truncated file, got %v", readErr)
	}

	// Client must have dropped the broken connection and still work on subsequent requests.
	if err := c.Ping(ctx); err != nil {
		t.Fatalf("Ping after truncated download: %v", err)
	}
}
