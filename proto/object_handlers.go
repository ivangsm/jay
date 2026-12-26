package proto

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ivangsm/jay/internal/objops"
	"github.com/ivangsm/jay/meta"
)

// mapObjopsStatus translates an objops.* sentinel into the proto StatusFoo
// byte + error-code string used by EncodeError. Returns (0, "", "") when the
// error is not a known objops sentinel — caller should treat as StatusInternal.
func mapObjopsStatus(err error) (status byte, msg, code string, handled bool) {
	switch {
	case errors.Is(err, objops.ErrBucketNotFound):
		return StatusNotFound, "bucket not found", "NoSuchBucket", true
	case errors.Is(err, objops.ErrObjectNotFound):
		return StatusNotFound, "object not found", "NoSuchKey", true
	case errors.Is(err, objops.ErrPolicyDenied), errors.Is(err, objops.ErrAccessDenied):
		return StatusForbidden, "access denied", "AccessDenied", true
	case errors.Is(err, objops.ErrObjectTooLarge):
		return StatusBadRequest, "object exceeds the configured maximum size", "EntityTooLarge", true
	case errors.Is(err, objops.ErrInvalidRange):
		return StatusBadRequest, "requested range not satisfiable", "InvalidRange", true
	}
	return 0, "", "", false
}

// handlePutObject delegates to objops.Service. On auth/bucket errors the
// frame data MUST be drained (up to MaxDrainSize; past it the answer goes out
// and the connection closes, see drainData) so the connection stays in a
// readable state for the next request.
func (h *connHandler) handlePutObject(req *request) error {
	bucket, key, contentType, metadata, skipETag, err := DecodePutObjectRequest(req.meta)
	if err != nil || key == "" {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	if req.dataLen > 0 && req.data == nil {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusBadRequest, req.streamID, "truncated request body", "IncompleteBody")
	}

	// objops.PutObject authorizes before it reads a byte and never drains
	// req.data on failure, so whatever it left unread is drained below to keep
	// the frame boundary.
	obj, err := h.objops.PutObject(
		context.TODO(), h.token,
		bucket, key, contentType,
		req.data,
		objops.PutOptions{UserMetadata: metadata, SkipETag: skipETag},
		h.identity(meta.ActionObjectPut),
	)
	if err != nil {
		// Drain any unread body bytes so the frame boundary is respected.
		if derr := drainData(req); derr != nil {
			return derr
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return h.writeError(StatusBadRequest, req.streamID, "truncated request body", "IncompleteBody")
		}
		if status, m, code, ok := mapObjopsStatus(err); ok {
			return h.writeError(status, req.streamID, m, code)
		}
		h.log.Error("put object", "err", err, "bucket", bucket, "key", key)
		return h.writeError(StatusInternal, req.streamID, "failed to store object", "InternalError")
	}

	if req.dataLen > 0 && req.body != nil && req.body.N > 0 {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusBadRequest, req.streamID, "truncated request body", "IncompleteBody")
	}

	if h.metrics != nil {
		h.metrics.PutObjectTotal.Add(1)
		h.metrics.BytesUploaded.Add(obj.SizeBytes)
	}

	resp, encErr := EncodePutResponse(obj.ETag, obj.ChecksumSHA256)
	return h.writeEncoded(StatusOK, req.streamID, resp, encErr)
}

// handleGetObject streams the object body directly from the underlying
// *os.File to the raw net.Conn so (*net.TCPConn).ReadFrom → sendfile(2) can
// fire on Linux. The framing prelude (header + meta) is written through the
// bufio writer and flushed before the body copy so the body path stays in
// kernel space.
func (h *connHandler) handleGetObject(req *request) error {
	bucket, key, err := DecodeBucketKey(req.meta)
	if err != nil || key == "" {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	obj, err := h.objops.HeadObject(context.TODO(), h.token, bucket, key, h.identity(meta.ActionObjectGet))
	if err != nil {
		if status, m, code, ok := mapObjopsStatus(err); ok {
			return h.writeError(status, req.streamID, m, code)
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	f, err := h.objops.OpenObjectFile(obj)
	if err != nil {
		for attempt := 0; attempt < 3 && errors.Is(err, os.ErrNotExist); attempt++ {
			// Re-resolve metadata after a concurrent replacement.
			obj, err = h.objops.HeadObject(context.TODO(), h.token, bucket, key, h.identity(meta.ActionObjectGet))
			if err != nil {
				if status, m, code, ok := mapObjopsStatus(err); ok {
					return h.writeError(status, req.streamID, m, code)
				}
				return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
			}
			f, err = h.objops.OpenObjectFile(obj)
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return h.writeError(StatusInternal, req.streamID, "object data unavailable", "ObjectUnavailable")
			}
			h.log.Error("read object", "err", err, "location", obj.LocationRef)
			return h.writeError(StatusInternal, req.streamID, "failed to read object", "InternalError")
		}
	}
	defer func() { _ = f.Close() }()

	resp, encErr := EncodeObjectInfo(
		obj.ContentType, obj.SizeBytes,
		obj.ETag, obj.ChecksumSHA256,
		obj.UpdatedAt.Format(time.RFC3339),
		obj.MetadataHeaders,
	)
	if encErr != nil {
		h.log.Error("encode response", "err", encErr)
		return h.writeError(StatusInternal, req.streamID, "failed to encode response", "InternalError")
	}

	if h.metrics != nil {
		h.metrics.GetObjectTotal.Add(1)
	}

	written, writeErr := h.writeResponseStreaming(StatusOK, req.streamID, resp, f, obj.SizeBytes)
	if h.metrics != nil && written > 0 {
		h.metrics.BytesDownloaded.Add(written)
	}
	return writeErr
}

// writeResponseStreaming writes the frame header + meta through the buffered
// writer, flushes, then copies the file body straight to the raw net.Conn so
// (*net.TCPConn).ReadFrom can delegate to sendfile(2).
func (h *connHandler) writeResponseStreaming(status byte, streamID uint32, meta []byte, file *os.File, dataLen int64) (int64, error) {
	// Arm a bounded write deadline for the frame header and metadata; body
	// chunks below extend it on progress so active large transfers are not
	// cut off while stalled clients time out in minDataWriteTimeout. Cleared
	// after the final flush in handleOneRequest.
	if err := h.conn.SetWriteDeadline(time.Now().Add(minDataWriteTimeout)); err != nil {
		return 0, err
	}
	if err := WriteHeader(h.bw, status, streamID, uint32(len(meta)), dataLen); err != nil {
		return 0, err
	}
	if len(meta) > 0 {
		if _, err := h.bw.Write(meta); err != nil {
			return 0, err
		}
	}
	if err := h.bw.Flush(); err != nil {
		return 0, err
	}
	if dataLen <= 0 || file == nil {
		return 0, nil
	}
	// Exactly dataLen bytes, never "until EOF": the header already promised
	// that count, so a file shorter than its metadata claims must fail the
	// request instead of leaving the stream one short frame out of alignment.
	// io.CopyN wraps the file in an io.LimitedReader, which
	// (*net.TCPConn).ReadFrom unwraps, so sendfile(2) still applies — for a
	// whole object, for a range, and per progress chunk alike.
	var written int64
	if !h.throughput.Enabled() {
		for remaining := dataLen; remaining > 0; {
			n := min(remaining, unthrottledWriteChunk)
			if err := h.conn.SetWriteDeadline(time.Now().Add(minDataWriteTimeout)); err != nil {
				return written, err
			}
			copied, err := io.CopyN(h.conn, file, n)
			written += copied
			if err != nil {
				if errors.Is(err, io.EOF) {
					if h.log != nil {
						h.log.Error("proto: stored file shorter than metadata size",
							"expected", dataLen, "remaining", remaining, "stream_id", streamID)
					}
					return written, fmt.Errorf("stored file truncated: %w", io.ErrUnexpectedEOF)
				}
				return written, err
			}
			remaining -= n
		}
		return written, nil
	}
	// Under a throughput cap the body goes out in pieces, each paid for
	// before it is sent. Every piece is still an io.CopyN from the file, so
	// each one is still a sendfile(2): the cap costs more syscalls, not the
	// zero-copy path.
	for remaining := dataLen; remaining > 0; {
		n := min(remaining, throttledWriteChunk)
		deadline := time.Now().Add(minDataWriteTimeout)
		if err := h.conn.SetWriteDeadline(deadline); err != nil {
			return written, err
		}
		if err := h.waitBytes(int(n), &deadline, h.conn.SetWriteDeadline); err != nil {
			return written, err
		}
		copied, err := io.CopyN(h.conn, file, n)
		written += copied
		if err != nil {
			if errors.Is(err, io.EOF) {
				if h.log != nil {
					h.log.Error("proto: stored file shorter than metadata size",
						"expected", dataLen, "remaining", remaining, "stream_id", streamID)
				}
				return written, fmt.Errorf("stored file truncated: %w", io.ErrUnexpectedEOF)
			}
			return written, err
		}
		remaining -= n
	}
	return written, nil
}

const (
	// unthrottledWriteChunk bounds each sendfile(2) chunk so write deadlines are
	// refreshed by progress on multi-gigabyte responses without losing zero-copy.
	unthrottledWriteChunk = 1 << 20

	// throttledWriteChunk is the piece of a response body paid for at a time
	// under a throughput cap. Big enough that a sendfile(2) per piece is cheap,
	// small enough that a capped token's download advances in steps a person
	// would call smooth.
	throttledWriteChunk = 256 << 10
)

// handleGetObjectRange is GetObject for a byte range. The response metadata is
// the same ObjectInfo as GetObject — size is the WHOLE object's — and the
// frame's data_len is the number of bytes actually served, which is the
// requested length clamped to the end of the object. A range that does not
// intersect the object is InvalidRange with no body, the native counterpart of
// HTTP 416.
//
// The body path is the one GetObject uses: file → raw conn, so sendfile(2)
// still applies to the sliced copy.
func (h *connHandler) handleGetObjectRange(req *request) error {
	bucket, key, offset, length, err := DecodeGetObjectRangeRequest(req.meta)
	if err != nil || key == "" {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	obj, err := h.objops.HeadObject(context.TODO(), h.token, bucket, key, h.identity(meta.ActionObjectGet))
	if err != nil {
		if status, m, code, ok := mapObjopsStatus(err); ok {
			return h.writeError(status, req.streamID, m, code)
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	f, err := h.objops.OpenObjectFile(obj)
	for attempt := 0; attempt < 3 && errors.Is(err, os.ErrNotExist); attempt++ {
		obj, err = h.objops.HeadObject(context.TODO(), h.token, bucket, key, h.identity(meta.ActionObjectGet))
		if err != nil {
			if status, m, code, ok := mapObjopsStatus(err); ok {
				return h.writeError(status, req.streamID, m, code)
			}
			return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
		}
		f, err = h.objops.OpenObjectFile(obj)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return h.writeError(StatusInternal, req.streamID, "object data unavailable", "ObjectUnavailable")
		}
		h.log.Error("read object range", "err", err, "location", obj.LocationRef)
		return h.writeError(StatusInternal, req.streamID, "failed to read object", "InternalError")
	}
	defer func() { _ = f.Close() }()

	start, n, err := objops.ResolveRange(offset, length, obj.SizeBytes)
	if err != nil {
		status, m, code, _ := mapObjopsStatus(err)
		return h.writeError(status, req.streamID, m, code)
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		h.log.Error("seek object range", "err", err, "location", obj.LocationRef, "offset", start)
		return h.writeError(StatusInternal, req.streamID, "failed to read object", "InternalError")
	}

	resp, encErr := EncodeObjectInfo(
		obj.ContentType, obj.SizeBytes,
		obj.ETag, obj.ChecksumSHA256,
		obj.UpdatedAt.Format(time.RFC3339),
		obj.MetadataHeaders,
	)
	if encErr != nil {
		h.log.Error("encode response", "err", encErr)
		return h.writeError(StatusInternal, req.streamID, "failed to encode response", "InternalError")
	}

	if h.metrics != nil {
		h.metrics.GetObjectTotal.Add(1)
	}

	written, writeErr := h.writeResponseStreaming(StatusOK, req.streamID, resp, f, n)
	if h.metrics != nil && written > 0 {
		h.metrics.BytesDownloaded.Add(written)
	}
	return writeErr
}

// handleCopyObject is a server-side copy through objops.CopyObject, which
// authorizes both ends. The response describes the new object; the error, when
// there is one, does not say which side it was about — the native error model
// has no resource field — so the message does.
func (h *connHandler) handleCopyObject(req *request) error {
	srcBucket, srcKey, dstBucket, dstKey, err := DecodeCopyObjectRequest(req.meta)
	if err != nil || srcKey == "" || dstKey == "" {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	obj, err := h.objops.CopyObject(context.TODO(), h.token,
		srcBucket, srcKey, dstBucket, dstKey,
		objops.CopyOptions{}, h.identity(meta.ActionObjectPut))
	if err != nil {
		if status, m, code, ok := mapObjopsStatus(err); ok {
			if side := objops.SideOfCopyError(err); side != "" {
				m = string(side) + ": " + m
			}
			return h.writeError(status, req.streamID, m, code)
		}
		h.log.Error("copy object", "err", err,
			"source", srcBucket+"/"+srcKey, "destination", dstBucket+"/"+dstKey)
		return h.writeError(StatusInternal, req.streamID, "failed to copy object", "InternalError")
	}

	if h.metrics != nil {
		h.metrics.PutObjectTotal.Add(1)
		h.metrics.BytesUploaded.Add(obj.SizeBytes)
	}

	resp, encErr := EncodeCopyObjectResponse(obj.ETag, obj.ChecksumSHA256, obj.SizeBytes, obj.CreatedAt.Format(time.RFC3339))
	return h.writeEncoded(StatusOK, req.streamID, resp, encErr)
}

// handleHeadObject returns object metadata only. No body frame.
func (h *connHandler) handleHeadObject(req *request) error {
	bucket, key, err := DecodeBucketKey(req.meta)
	if err != nil || key == "" {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	obj, err := h.objops.HeadObject(context.TODO(), h.token, bucket, key, h.identity(meta.ActionObjectGet))
	if err != nil {
		if status, m, code, ok := mapObjopsStatus(err); ok {
			return h.writeError(status, req.streamID, m, code)
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	if h.metrics != nil {
		h.metrics.HeadObjectTotal.Add(1)
	}

	resp, encErr := EncodeObjectInfo(
		obj.ContentType, obj.SizeBytes,
		obj.ETag, obj.ChecksumSHA256,
		obj.UpdatedAt.Format(time.RFC3339),
		obj.MetadataHeaders,
	)
	if encErr != nil {
		h.log.Error("encode response", "err", encErr)
		return h.writeError(StatusInternal, req.streamID, "failed to encode response", "InternalError")
	}

	return h.writeResponseCombined(StatusOK, req.streamID, resp)
}

// handleDeleteObject returns StatusOK for both existing-then-deleted and
// already-absent objects (S3 semantics). objops.DeleteObject collapses the
// not-found case into nil, so we only have to distinguish the policy /
// bucket-not-found / internal branches.
func (h *connHandler) handleDeleteObject(req *request) error {
	bucket, key, err := DecodeBucketKey(req.meta)
	if err != nil || key == "" {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	if err := h.objops.DeleteObject(context.TODO(), h.token, bucket, key, h.identity(meta.ActionObjectDelete)); err != nil {
		if status, m, code, ok := mapObjopsStatus(err); ok {
			return h.writeError(status, req.streamID, m, code)
		}
		h.log.Error("delete object", "err", err, "bucket", bucket, "key", key)
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	if h.metrics != nil {
		h.metrics.DeleteObjectTotal.Add(1)
	}

	return h.writeResponse(StatusOK, req.streamID, nil, nil, 0)
}

// drainData reads out whatever the handler left unread of the request body,
// so the next ReadHeader lands on a frame boundary. It is what lets a handler
// answer an error and keep the connection.
//
// It accounts for what is actually left (req.body.N), not for dataLen: a
// handler that failed after consuming the whole body leaves nothing to drain,
// however large the frame was. Only when more than MaxDrainSize remains does
// it give up on the connection, and it does so by setting req.closeAfter
// rather than by returning an error, so the handler still writes its answer —
// a peer refused mid-upload gets "AccessDenied" or "EntityTooLarge", not a
// connection that silently dropped. The server closes after that answer.
//
// It reads req.body directly, not req.data: a drained body is not stored or
// served, so it is not charged to the token's throughput budget.
//
// The returned error is a failure of the connection itself, and the caller
// must return it without answering.
func drainData(req *request) error {
	if req.body == nil || req.body.N == 0 {
		return nil
	}
	if req.body.N > MaxDrainSize {
		req.closeAfter = true
		return nil
	}
	// io.Copy treats EOF as the end, not an error. A peer that disconnected
	// mid-body therefore "drains" short; the answer write that follows is
	// what fails, and it closes the connection.
	_, err := io.Copy(io.Discard, req.body)
	return err
}

// emptyReader is the body of a multipart part that carries no bytes. It lives
// here because the proto multipart handlers pass a raw reader to
// store.WritePart directly instead of going through objops.
type emptyReader struct{}

func (e *emptyReader) Read(p []byte) (int, error) { return 0, io.EOF }
