package proto

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
	"uuid"

	"github.com/ivangsm/jay/internal/objops"
	"github.com/ivangsm/jay/meta"
	"github.com/ivangsm/jay/store"
)

func (h *connHandler) multipartUploadForRequest(bucket, key, uploadID string) (*meta.Bucket, *meta.MultipartUpload, error) {
	upload, err := h.db.GetMultipartUpload(uploadID)
	if err != nil {
		return nil, nil, err
	}
	bkt, err := h.db.GetBucketByID(upload.BucketID)
	if err != nil {
		if errors.Is(err, meta.ErrBucketNotFound) {
			return nil, nil, meta.ErrUploadNotFound
		}
		return nil, nil, err
	}
	if bkt.Name != bucket || upload.ObjectKey != key {
		return nil, nil, meta.ErrUploadNotFound
	}
	return bkt, upload, nil
}

func (h *connHandler) authorizeMultipart(tokenBucket *meta.Bucket, action, key string) error {
	if err := h.authorizeBucketAccess(tokenBucket, action, key); err != nil {
		return err
	}
	return h.auth.AuthorizeWithPolicy(h.token, action, tokenBucket.Name, key, h.sourceIP, tokenBucket.PolicyJSON)
}

func (h *connHandler) handleCreateMultipartUpload(req *request) error {
	bucket, key, contentType, err := DecodeCreateMultipartRequest(req.meta)
	if err != nil || key == "" {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	bkt, err := h.db.GetBucket(bucket)
	if err != nil {
		if errors.Is(err, meta.ErrBucketNotFound) {
			return h.writeError(StatusNotFound, req.streamID, "bucket not found", "NoSuchBucket")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}
	if err := h.authorizeMultipart(bkt, meta.ActionMultipartCreate, key); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	if contentType == "" {
		contentType = "application/octet-stream"
	}

	upload := &meta.MultipartUpload{
		UploadID:    uuid.New().String(),
		BucketID:    bkt.ID,
		ObjectKey:   key,
		ContentType: contentType,
		InitiatedBy: h.token.AccountID,
		CreatedAt:   time.Now().UTC(),
		State:       "initiated",
	}

	if err := h.db.CreateMultipartUpload(upload); err != nil {
		h.log.Error("create multipart", "err", err)
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	// Encode uploadID as a simple string
	resp, encErr := EncodeBucket(upload.UploadID)
	return h.writeEncoded(StatusOK, req.streamID, resp, encErr)
}

func (h *connHandler) handleUploadPart(req *request) error {
	bucket, key, uploadID, partNumber, err := DecodeUploadPartRequest(req.meta)
	if err != nil || key == "" {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	bkt, upload, err := h.multipartUploadForRequest(bucket, key, uploadID)
	if err != nil {
		if derr := drainData(req); derr != nil {
			return derr
		}
		if errors.Is(err, meta.ErrUploadNotFound) {
			return h.writeError(StatusNotFound, req.streamID, "upload not found", "NoSuchUpload")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}
	if err := h.authorizeMultipart(bkt, meta.ActionMultipartUpload, key); err != nil {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	if upload.InitiatedBy != h.token.AccountID {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	if upload.State != "initiated" && upload.State != "active" {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusBadRequest, req.streamID, "upload not active", "InvalidArgument")
	}

	if partNumber < 1 || partNumber > meta.MaxMultipartParts {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusBadRequest, req.streamID, "part number must be between 1 and 10000", "InvalidArgument")
	}

	var maxSize int64
	if h.objops != nil {
		maxSize = h.objops.MaxObjectSize()
	}
	if maxSize > 0 && req.dataLen > maxSize {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusBadRequest, req.streamID, "part exceeds the configured maximum size", "EntityTooLarge")
	}

	if req.dataLen > 0 && req.data == nil {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusBadRequest, req.streamID, "truncated request body", "IncompleteBody")
	}

	md5Hash := md5.New()
	var body io.Reader
	if req.data != nil {
		body = io.TeeReader(req.data, md5Hash)
	} else {
		body = &emptyReader{}
	}

	verify := func(_ string, size int64) error {
		if maxSize > 0 && size > maxSize {
			return objops.ErrObjectTooLarge
		}
		if req.dataLen > 0 && (size != req.dataLen || (req.body != nil && req.body.N > 0)) {
			return io.ErrUnexpectedEOF
		}
		return nil
	}

	partToken := uuid.New().String()
	checksum, size, locationRef, err := h.store.WritePartVersionedVerified(uploadID, partNumber, partToken, body, verify)
	if err != nil {
		// WritePartVersionedVerified may have failed before or mid-way through
		// consuming the body; its defer cleans up the .writing temp file without
		// touching any previously accepted part version. Drain the remainder so
		// the next ReadHeader on this connection doesn't read leftover body bytes.
		if derr := drainData(req); derr != nil {
			return derr
		}
		if errors.Is(err, objops.ErrObjectTooLarge) {
			return h.writeError(StatusBadRequest, req.streamID, "part exceeds the configured maximum size", "EntityTooLarge")
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return h.writeError(StatusBadRequest, req.streamID, "truncated request body", "IncompleteBody")
		}
		h.log.Error("write part", "err", err)
		return h.writeError(StatusInternal, req.streamID, "failed to write part", "InternalError")
	}

	if req.dataLen > 0 && req.body != nil && req.body.N > 0 {
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusBadRequest, req.streamID, "truncated request body", "IncompleteBody")
	}

	etag := hex.EncodeToString(md5Hash.Sum(nil))

	part := meta.MultipartPart{
		PartNumber:     partNumber,
		Size:           size,
		ETag:           etag,
		ChecksumSHA256: checksum,
		LocationRef:    locationRef,
		Token:          partToken,
		CreatedAt:      time.Now().UTC(),
	}

	replacedToken, replaced, err := h.db.AddMultipartPartReplacing(uploadID, part)
	if err != nil {
		h.store.Cleanup(locationRef)
		h.log.Error("add part meta", "err", err)
		// The body was fully consumed by WritePartVersionedVerified at this point;
		// drain defensively anyway — drainData treats an exhausted body as a no-op.
		if derr := drainData(req); derr != nil {
			return derr
		}
		return h.writeError(StatusInternal, req.streamID, "failed to register part", "InternalError")
	}

	if replaced {
		var oldLoc string
		if replacedToken != "" {
			if loc, locErr := store.PartPathVersioned(uploadID, partNumber, replacedToken); locErr == nil {
				oldLoc = loc
			}
		} else {
			oldLoc = store.PartPath(uploadID, partNumber)
		}
		if oldLoc != "" && oldLoc != locationRef {
			h.store.Cleanup(oldLoc)
		}
	}

	resp, encErr := EncodePutResponse(etag, checksum)
	return h.writeEncoded(StatusOK, req.streamID, resp, encErr)
}

func (h *connHandler) handleCompleteMultipart(req *request) error {
	bucket, key, uploadID, partNumbers, partETags, err := DecodeCompleteMultipartRequestWithETags(req.meta)
	if err != nil || key == "" {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	bkt, existing, err := h.multipartUploadForRequest(bucket, key, uploadID)
	if err != nil {
		if errors.Is(err, meta.ErrUploadNotFound) {
			return h.writeError(StatusNotFound, req.streamID, "upload not found", "NoSuchUpload")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}
	if err := h.authorizeMultipart(bkt, meta.ActionMultipartComplete, key); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}
	if existing.InitiatedBy != h.token.AccountID {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	upload, storedParts, err := h.db.BeginCompleteMultipartUpload(uploadID)
	if err != nil {
		if errors.Is(err, meta.ErrUploadNotFound) {
			return h.writeError(StatusNotFound, req.streamID, "upload not found", "NoSuchUpload")
		}
		if errors.Is(err, meta.ErrUploadNotActive) {
			return h.writeError(StatusConflict, req.streamID, "upload is not active", "OperationAborted")
		}
		h.log.Error("begin complete multipart", "err", err, "upload", uploadID)
		return h.writeError(StatusInternal, req.streamID, "failed to complete", "InternalError")
	}

	abortCompleting := func() {
		if aerr := h.db.AbortCompletingMultipartUpload(uploadID); aerr != nil {
			h.log.Warn("abort completing multipart", "err", aerr, "upload_id", uploadID)
		}
	}

	storedByNum := make(map[int]meta.MultipartPart, len(storedParts))
	for _, p := range storedParts {
		storedByNum[p.PartNumber] = p
	}
	requested := make(map[int]bool, len(partNumbers))
	for i, pn := range partNumbers {
		if pn < 1 || pn > meta.MaxMultipartParts {
			abortCompleting()
			return h.writeError(StatusBadRequest, req.streamID, "invalid part number", "InvalidPart")
		}
		stored, ok := storedByNum[pn]
		if !ok {
			abortCompleting()
			return h.writeError(StatusBadRequest, req.streamID, "one or more specified parts could not be found", "InvalidPart")
		}
		if i < len(partETags) {
			if clientETag := normalizePartETag(partETags[i]); clientETag != "" && !strings.EqualFold(clientETag, stored.ETag) {
				abortCompleting()
				return h.writeError(StatusBadRequest, req.streamID, "one or more specified parts could not be found or the ETag did not match", "InvalidPart")
			}
		}
		requested[pn] = true
	}

	// storedParts is already sorted ascending by PartNumber.
	selectedParts := make([]meta.MultipartPart, 0, len(requested))
	for _, p := range storedParts {
		if requested[p.PartNumber] {
			selectedParts = append(selectedParts, p)
		}
	}

	var maxSize int64
	if h.objops != nil {
		maxSize = h.objops.MaxObjectSize()
	}

	var totalSize int64
	partLocations := make([]string, len(selectedParts))
	for i, p := range selectedParts {
		if p.Size < 0 || totalSize > math.MaxInt64-p.Size {
			abortCompleting()
			return h.writeError(StatusBadRequest, req.streamID, "assembled object exceeds the configured maximum size", "EntityTooLarge")
		}
		totalSize += p.Size
		if maxSize > 0 && totalSize > maxSize {
			abortCompleting()
			return h.writeError(StatusBadRequest, req.streamID, "assembled object exceeds the configured maximum size", "EntityTooLarge")
		}
		if p.Token != "" {
			loc, locErr := store.PartPathVersioned(uploadID, p.PartNumber, p.Token)
			if locErr != nil {
				abortCompleting()
				h.log.Error("resolve versioned part path", "err", locErr, "upload", uploadID, "part", p.PartNumber)
				return h.writeError(StatusInternal, req.streamID, "failed to assemble", "InternalError")
			}
			partLocations[i] = loc
		} else {
			partLocations[i] = p.LocationRef
		}
	}

	objectID := uuid.New().String()
	checksum, size, locationRef, err := h.store.AssembleParts(bkt.ID, objectID, partLocations)
	if err != nil {
		abortCompleting()
		h.log.Error("assemble parts", "err", err)
		return h.writeError(StatusInternal, req.streamID, "failed to assemble", "InternalError")
	}
	if maxSize > 0 && size > maxSize {
		h.store.Cleanup(locationRef)
		abortCompleting()
		return h.writeError(StatusBadRequest, req.streamID, "assembled object exceeds the configured maximum size", "EntityTooLarge")
	}

	etag := computeMultipartETag(selectedParts)

	obj := &meta.Object{
		BucketID:       bkt.ID,
		Key:            key,
		ObjectID:       objectID,
		State:          "active",
		SizeBytes:      size,
		ContentType:    upload.ContentType,
		ETag:           etag,
		ChecksumSHA256: checksum,
		LocationRef:    locationRef,
		CreatedAt:      time.Now().UTC(),
	}

	prev, err := h.db.PutObjectMeta(obj)
	if err != nil {
		h.store.Cleanup(locationRef)
		abortCompleting()
		return h.writeError(StatusInternal, req.streamID, "failed to store metadata", "InternalError")
	}

	if prev != nil && prev.LocationRef != locationRef {
		if err := h.store.DeleteObject(prev.LocationRef); err != nil {
			h.log.Warn("delete previous object version", "err", err, "location", prev.LocationRef)
		}
	}

	if err := h.db.MarkMultipartUploadCompleted(uploadID); err != nil {
		// The object is already durably committed above, so a concurrent
		// Complete that got here first (upload no longer "completing") must not
		// turn into an error for this caller — Complete is idempotent past the
		// metadata commit. Mirrors the HTTP handler.
		if errors.Is(err, meta.ErrUploadNotActive) || errors.Is(err, meta.ErrUploadNotFound) {
			h.log.Warn("multipart already finalized by a concurrent complete", "upload_id", uploadID)
		} else {
			h.log.Error("mark multipart completed", "err", err, "upload_id", uploadID)
			return h.writeError(StatusInternal, req.streamID, "failed to finalize upload", "InternalError")
		}
	}

	if err := h.store.CleanupUploadParts(uploadID); err != nil {
		h.log.Warn("cleanup upload parts", "err", err, "upload_id", uploadID)
	}
	if err := h.db.DeleteMultipartUpload(uploadID); err != nil {
		h.log.Warn("delete multipart upload record", "err", err, "upload_id", uploadID)
	}

	if h.metrics != nil {
		h.metrics.PutObjectTotal.Add(1)
		h.metrics.BytesUploaded.Add(size)
	}

	resp, encErr := EncodeCompleteMultipartResponse(etag, checksum, size)
	return h.writeEncoded(StatusOK, req.streamID, resp, encErr)
}

func (h *connHandler) handleAbortMultipart(req *request) error {
	bucket, key, uploadID, err := DecodeBucketKeyUpload(req.meta)
	if err != nil || key == "" {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	bkt, _, err := h.multipartUploadForRequest(bucket, key, uploadID)
	if err != nil {
		if errors.Is(err, meta.ErrUploadNotFound) {
			return h.writeError(StatusNotFound, req.streamID, "upload not found", "NoSuchUpload")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}
	if err := h.authorizeMultipart(bkt, meta.ActionMultipartAbort, key); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	existing, err := h.db.GetMultipartUpload(uploadID)
	if err != nil {
		if errors.Is(err, meta.ErrUploadNotFound) {
			return h.writeError(StatusNotFound, req.streamID, "upload not found", "NoSuchUpload")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}
	if existing.InitiatedBy != h.token.AccountID {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	upload, err := h.db.AbortMultipartUpload(uploadID)
	if err != nil {
		// A completed/aborted upload is no longer an active upload, so S3
		// semantics say NoSuchUpload rather than an internal error.
		if errors.Is(err, meta.ErrUploadNotFound) || errors.Is(err, meta.ErrUploadNotActive) {
			return h.writeError(StatusNotFound, req.streamID, "upload not found", "NoSuchUpload")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	if err := h.store.CleanupUploadParts(upload.UploadID); err != nil {
		h.log.Warn("cleanup upload parts", "err", err, "upload_id", upload.UploadID)
	}
	if err := h.db.DeleteMultipartUpload(uploadID); err != nil {
		h.log.Warn("delete multipart upload record", "err", err, "upload_id", uploadID)
	}

	return h.writeResponse(StatusOK, req.streamID, nil, nil, 0)
}

func (h *connHandler) handleListParts(req *request) error {
	bucket, key, uploadID, err := DecodeBucketKeyUpload(req.meta)
	if err != nil || key == "" {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	bkt, upload, err := h.multipartUploadForRequest(bucket, key, uploadID)
	if err != nil {
		if errors.Is(err, meta.ErrUploadNotFound) {
			return h.writeError(StatusNotFound, req.streamID, "upload not found", "NoSuchUpload")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}
	if err := h.authorizeMultipart(bkt, meta.ActionMultipartUpload, key); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}
	if upload.InitiatedBy != h.token.AccountID {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	entries := make([]PartInfoEntry, len(upload.Parts))
	for i, p := range upload.Parts {
		entries[i] = PartInfoEntry{
			PartNumber:     p.PartNumber,
			Size:           p.Size,
			ETag:           p.ETag,
			ChecksumSHA256: p.ChecksumSHA256,
		}
	}

	resp, encErr := EncodeListPartsResponse(entries)
	if encErr != nil {
		h.log.Error("encode list parts response", "err", encErr)
		return h.writeError(StatusInternal, req.streamID, "failed to encode response", "InternalError")
	}
	if len(resp) > MaxMetaSize {
		return h.writeError(StatusBadRequest, req.streamID, "parts list exceeds maximum metadata frame size", "InvalidArgument")
	}
	return h.writeEncoded(StatusOK, req.streamID, resp, nil)
}

func normalizePartETag(etag string) string {
	return strings.Trim(strings.TrimSpace(etag), `"`)
}

func computeMultipartETag(parts []meta.MultipartPart) string {
	h := md5.New()
	for _, p := range parts {
		partMD5, _ := hex.DecodeString(p.ETag)
		h.Write(partMD5)
	}
	return fmt.Sprintf("%s-%d", hex.EncodeToString(h.Sum(nil)), len(parts))
}
