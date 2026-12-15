package proto

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestWriteFrame_NilReaderWithPositiveDataLenReturnsError(t *testing.T) {
	var buf bytes.Buffer
	err := WriteFrame(&buf, OpPutObject, 1, []byte("meta"), nil, 10)
	if err == nil {
		t.Fatal("expected error when dataLen > 0 and data == nil")
	}
	if buf.Len() != 0 {
		t.Fatalf("expected 0 bytes written on error, wrote %d", buf.Len())
	}

	// dataLen == 0 with nil reader remains valid.
	if err := WriteFrame(&buf, OpPing, 2, nil, nil, 0); err != nil {
		t.Fatalf("WriteFrame with dataLen=0 and data=nil: %v", err)
	}
}

func TestWriteHandshake_ValidatesCredentialLength(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHandshake(&buf, ""); !errors.Is(err, ErrHandshakeCredentials) {
		t.Fatalf("empty creds: got %v, want ErrHandshakeCredentials", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("empty creds wrote %d bytes, want 0", buf.Len())
	}

	oversized := strings.Repeat("a", math.MaxUint16+1)
	if err := WriteHandshake(&buf, oversized); !errors.Is(err, ErrHandshakeCredentials) {
		t.Fatalf("oversized creds: got %v, want ErrHandshakeCredentials", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("oversized creds wrote %d bytes, want 0", buf.Len())
	}

	atLimit := strings.Repeat("b", math.MaxUint16)
	if err := WriteHandshake(&buf, atLimit); err != nil {
		t.Fatalf("creds at uint16 limit failed: %v", err)
	}
	got, err := ReadHandshake(&buf)
	if err != nil {
		t.Fatalf("ReadHandshake at limit: %v", err)
	}
	if got != atLimit {
		t.Fatalf("ReadHandshake mismatch: got len=%d, want len=%d", len(got), len(atLimit))
	}
}

func TestTrimListObjectsResponse_RespectsCapAndLexOrder(t *testing.T) {
	entries := []ListObjectEntry{
		{Key: "a.txt", Size: 1, ETag: "e1", ChecksumSHA256: "s1", LastModified: "2026-01-01T00:00:00Z", ContentType: "text/plain"},
		{Key: "c.txt", Size: 2, ETag: "e2", ChecksumSHA256: "s2", LastModified: "2026-01-01T00:00:00Z", ContentType: "text/plain"},
		{Key: "e.txt", Size: 3, ETag: "e3", ChecksumSHA256: "s3", LastModified: "2026-01-01T00:00:00Z", ContentType: "text/plain"},
	}
	prefixes := []string{"b/", "d/"}

	// Pick a cap large enough for "a.txt" and "b/", too small to also include "c.txt".
	twoItems, err := EncodeListObjectsResponse(entries[:1], prefixes[:1], true, "b/")
	if err != nil {
		t.Fatal(err)
	}
	threeItems, err := EncodeListObjectsResponse(entries[:2], prefixes[:1], true, "c.txt")
	if err != nil {
		t.Fatal(err)
	}
	capBytes := (len(twoItems) + len(threeItems)) / 2

	resp, err := trimListObjectsResponse(entries, prefixes, capBytes)
	if err != nil {
		t.Fatalf("trimListObjectsResponse: %v", err)
	}
	if len(resp) > capBytes {
		t.Fatalf("trimmed len %d exceeds cap %d", len(resp), capBytes)
	}

	gotObjs, gotPrefixes, truncated, nextStartAfter, err := DecodeListObjectsResponse(resp)
	if err != nil {
		t.Fatalf("DecodeListObjectsResponse: %v", err)
	}
	if !truncated {
		t.Fatal("expected isTruncated=true")
	}
	if len(gotObjs) != 1 || gotObjs[0].Key != "a.txt" {
		t.Fatalf("gotObjs = %+v, want [a.txt]", gotObjs)
	}
	if len(gotPrefixes) != 1 || gotPrefixes[0] != "b/" {
		t.Fatalf("gotPrefixes = %+v, want [b/]", gotPrefixes)
	}
	if nextStartAfter != "b/" {
		t.Fatalf("nextStartAfter = %q, want %q", nextStartAfter, "b/")
	}

	// Verify full-cap trimming works with many entries under MaxMetaSize.
	many := make([]ListObjectEntry, 3000)
	for i := range many {
		many[i] = ListObjectEntry{
			Key:            fmt.Sprintf("dir/%05d-%s", i, strings.Repeat("k", 500)),
			Size:           int64(i),
			ETag:           strings.Repeat("a", 32),
			ChecksumSHA256: strings.Repeat("b", 64),
			LastModified:   "2026-01-01T00:00:00Z",
			ContentType:    "application/octet-stream",
		}
	}
	trimmed, err := trimListObjectsResponse(many, nil, MaxMetaSize)
	if err != nil {
		t.Fatalf("trimListObjectsResponse large: %v", err)
	}
	if len(trimmed) > MaxMetaSize {
		t.Fatalf("trimmed len %d exceeds MaxMetaSize %d", len(trimmed), MaxMetaSize)
	}
	objs, _, trunc, next, err := DecodeListObjectsResponse(trimmed)
	if err != nil {
		t.Fatalf("decode large trimmed: %v", err)
	}
	if !trunc || len(objs) == 0 || len(objs) >= len(many) {
		t.Fatalf("unexpected trim outcome: trunc=%v count=%d/%d", trunc, len(objs), len(many))
	}
	if next != objs[len(objs)-1].Key {
		t.Fatalf("nextStartAfter = %q, want last included key %q", next, objs[len(objs)-1].Key)
	}
}

func TestCompleteMultipartRequestWithETags_CodecAndCompat(t *testing.T) {
	// Legacy encoding without ETags decodes cleanly with nil partETags.
	legacy, err := EncodeCompleteMultipartRequest("bkt", "key", "up", []int{1, 2})
	if err != nil {
		t.Fatalf("EncodeCompleteMultipartRequest: %v", err)
	}
	b, k, u, nums, etags, err := DecodeCompleteMultipartRequestWithETags(legacy)
	if err != nil {
		t.Fatalf("DecodeCompleteMultipartRequestWithETags(legacy): %v", err)
	}
	if b != "bkt" || k != "key" || u != "up" || len(nums) != 2 || len(etags) != 0 {
		t.Fatalf("unexpected legacy decode: b=%q k=%q u=%q nums=%v etags=%v", b, k, u, nums, etags)
	}

	// Empty-only ETags slice emits identical bytes to legacy format.
	emptyETags, err := EncodeCompleteMultipartRequestWithETags("bkt", "key", "up", []int{1, 2}, []string{"", ""})
	if err != nil {
		t.Fatalf("EncodeCompleteMultipartRequestWithETags(empty): %v", err)
	}
	if !bytes.Equal(emptyETags, legacy) {
		t.Fatal("expected empty partETags to match legacy wire format")
	}

	// Non-empty ETags round-trip cleanly.
	withETags, err := EncodeCompleteMultipartRequestWithETags("bkt", "key", "up", []int{1, 2}, []string{"etag1", "etag2"})
	if err != nil {
		t.Fatalf("EncodeCompleteMultipartRequestWithETags: %v", err)
	}
	_, _, _, nums, etags, err = DecodeCompleteMultipartRequestWithETags(withETags)
	if err != nil {
		t.Fatalf("DecodeCompleteMultipartRequestWithETags: %v", err)
	}
	if len(nums) != 2 || len(etags) != 2 || etags[0] != "etag1" || etags[1] != "etag2" {
		t.Fatalf("unexpected decode with ETags: nums=%v etags=%v", nums, etags)
	}

	// Legacy decoder remains compatible with frames carrying trailing ETags.
	b, k, u, nums, err = DecodeCompleteMultipartRequest(withETags)
	if err != nil || b != "bkt" || k != "key" || u != "up" || len(nums) != 2 {
		t.Fatalf("DecodeCompleteMultipartRequest(withETags): b=%q k=%q u=%q nums=%v err=%v", b, k, u, nums, err)
	}

	// Mismatched lengths are rejected.
	if _, err := EncodeCompleteMultipartRequestWithETags("bkt", "key", "up", []int{1, 2}, []string{"only-one"}); err == nil {
		t.Fatal("expected error when partETags count mismatches partNumbers count")
	}
}
