package api

import (
	"bytes"
	"cmp"
	"crypto/md5"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/ivangsm/jay/auth"
	"github.com/ivangsm/jay/internal/jsonx"
	"github.com/ivangsm/jay/internal/objops"
	"github.com/ivangsm/jay/meta"
	"github.com/ivangsm/jay/store"
)

const (
	// s3ErrInvalidPart is returned by CompleteMultipartUpload when a part listed by
	// the client is unknown or its ETag does not match the stored one.
	s3ErrInvalidPart = "InvalidPart"
	// s3ErrOperationAborted is returned when CompleteMultipartUpload races with
	// another concurrent completion on the same uploadID.
	s3ErrOperationAborted = "OperationAborted"
	// maxCompleteXMLBody caps the CompleteMultipartUpload XML body size at 4 MiB.
	maxCompleteXMLBody = 4 << 20
	// defaultMaxParts is the default and maximum page size for ListParts.
	defaultMaxParts = 1000
)

type listPartsResult struct {
	XMLName              xml.Name `xml:"ListPartsResult"`
	XMLNS                string   `xml:"xmlns,attr"`
	Bucket               string   `xml:"Bucket"`
	Key                  string   `xml:"Key"`
	UploadID             string   `xml:"UploadId"`
	PartNumberMarker     int      `xml:"PartNumberMarker"`
	NextPartNumberMarker int      `xml:"NextPartNumberMarker"`
	MaxParts             int      `xml:"MaxParts"`
	IsTruncated          bool     `xml:"IsTruncated"`
	Parts                []S3Part `xml:"Part"`
}

// normalizeETag strips the surrounding quotes (and any surrounding whitespace)
// clients wrap ETags in, so a client-supplied `"abc"` compares equal to the
// bare `abc` we store. Inverse of formatETag.
func normalizeETag(etag string) string {
	return strings.Trim(strings.TrimSpace(etag), `"`)
}

func (h *Handler) denyMultipartPolicy(w http.ResponseWriter, r *http.Request, bucket *meta.Bucket, action, objectKey string) bool {
	if len(bucket.PolicyJSON) == 0 {
		return false
	}

	// Lenient, not v2's defaults: under case-sensitive matching an AWS-style
	// policy ("Effect"/"Statements") parses with its Deny silently gone.
	var policy auth.BucketPolicy
	if err := jsonv2.Unmarshal(bucket.PolicyJSON, &policy, jsonx.Lenient); err != nil {
		h.log.Warn("multipart: malformed bucket policy, failing closed", "bucket", bucket.Name, "err", err)
		if h.metrics != nil {
			h.metrics.AuthFailures.Add(1)
		}
		writeS3Error(w, r, http.StatusForbidden, S3ErrAccessDenied, "Access denied", r.URL.Path)
		return true
	}
	policy.Compile()

	tokenID := ""
	if tok := tokenFromContext(r.Context()); tok != nil {
		tokenID = tok.TokenID
	}
	if auth.EvaluatePolicyDeny(&policy, tokenID, action, objectKey, clientIP(r, h.trustProxyHeaders)) {
		if h.metrics != nil {
			h.metrics.AuthFailures.Add(1)
		}
		writeS3Error(w, r, http.StatusForbidden, S3ErrAccessDenied, "Access denied", r.URL.Path)
		return true
	}
	return false
}

func (h *Handler) multipartUploadForRequest(w http.ResponseWriter, r *http.Request, bucketName, objectKey, uploadID string) (*meta.Bucket, *meta.MultipartUpload, bool) {
	upload, err := h.db.GetMultipartUpload(uploadID)
	if err != nil {
		if errors.Is(err, meta.ErrUploadNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "Upload not found", "/"+bucketName+"/"+objectKey)
			return nil, nil, false
		}
		writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Internal error", "/"+bucketName+"/"+objectKey)
		return nil, nil, false
	}

	bucket, err := h.db.GetBucketByID(upload.BucketID)
	if err != nil {
		if errors.Is(err, meta.ErrBucketNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "Upload not found", "/"+bucketName+"/"+objectKey)
			return nil, nil, false
		}
		writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Internal error", "/"+bucketName+"/"+objectKey)
		return nil, nil, false
	}

	if bucket.Name != bucketName || upload.ObjectKey != objectKey {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "Upload not found", "/"+bucketName+"/"+objectKey)
		return nil, nil, false
	}
	return bucket, upload, true
}

// handleCreateMultipartUpload handles POST /<bucket>/<key>?uploads
func (h *Handler) handleCreateMultipartUpload(w http.ResponseWriter, r *http.Request, bucketName, objectKey string) {
	_, ok := h.requireAuth(r, w, meta.ActionMultipartCreate, bucketName, objectKey)
	if !ok {
		return
	}

	bucket, err := h.db.GetBucket(bucketName)
	if err != nil {
		if errors.Is(err, meta.ErrBucketNotFound) {
			writeS3Error(w, r, http.StatusNotFound, S3ErrNoSuchBucket, "Bucket not found", "/"+bucketName)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Internal error", "/"+bucketName)
		return
	}
	if h.denyMultipartPolicy(w, r, bucket, meta.ActionMultipartCreate, objectKey) {
		return
	}

	// S3 lets the client name here the algorithm every part will carry. jay
	// does not need to remember it — each part is verified against the digest
	// it declares — but an algorithm jay cannot compute has to be refused now
	// rather than after the client has uploaded a gigabyte of parts. The AWS
	// CLI sends CRC64NVME on every multipart it starts.
	if declared := strings.TrimSpace(r.Header.Get(checksumAlgorithmHeader)); declared != "" {
		if _, ok := objops.ParseChecksumAlgorithm(declared); !ok {
			writeS3Error(w, r, http.StatusBadRequest, s3ErrInvalidRequest,
				"Invalid checksum declaration: unknown checksum algorithm "+declared,
				"/"+bucketName+"/"+objectKey)
			return
		}
	}

	uploadID := uuid.New().String()

	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	token := tokenFromContext(r.Context())
	initiatedBy := ""
	if token != nil {
		initiatedBy = token.AccountID
	}

	userMeta := extractUserMetadataHeaders(r.Header)

	upload := &meta.MultipartUpload{
		UploadID:        uploadID,
		BucketID:        bucket.ID,
		ObjectKey:       objectKey,
		ContentType:     contentType,
		MetadataHeaders: userMeta,
		InitiatedBy:     initiatedBy,
		CreatedAt:       time.Now().UTC(),
		State:           "initiated",
	}

	if err := h.db.CreateMultipartUpload(upload); err != nil {
		h.log.Error("create multipart upload", "err", err)
		writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Internal error", "/"+bucketName+"/"+objectKey)
		return
	}

	writeXML(w, r, http.StatusOK, InitiateMultipartUploadResult{
		XMLNS:    s3Namespace,
		Bucket:   bucketName,
		Key:      objectKey,
		UploadID: uploadID,
	})
}

// handleUploadPart handles PUT /<bucket>/<key>?uploadId=X&partNumber=N
//
// A part carries its own client-declared checksum and is verified exactly like
// a whole object: a part accepted with a digest nobody checked corrupts the
// assembled object just as thoroughly, and by then the client has an ETag and a
// 200 for every part it sent. The AWS CLI declares a CRC64NVME on every part.
func (h *Handler) handleUploadPart(w http.ResponseWriter, r *http.Request, bucketName, objectKey, uploadID string) {
	token, ok := h.requireAuth(r, w, meta.ActionMultipartUpload, bucketName, objectKey)
	if !ok {
		return
	}

	resource := "/" + bucketName + "/" + objectKey
	if strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source")) != "" {
		writeS3Error(w, r, http.StatusNotImplemented, S3ErrNotImplemented,
			"UploadPartCopy is not implemented", resource)
		return
	}

	verifier, ok := h.checksumVerifierFor(w, r, resource)
	if !ok {
		return
	}

	partNumberStr := r.URL.Query().Get("partNumber")
	partNumber, err := strconv.Atoi(partNumberStr)
	if err != nil || partNumber < 1 || partNumber > 10000 {
		writeS3Error(w, r, http.StatusBadRequest, S3ErrInvalidArgument, "Invalid part number", resource)
		return
	}

	bucket, upload, ok := h.multipartUploadForRequest(w, r, bucketName, objectKey, uploadID)
	if !ok {
		return
	}
	if h.denyMultipartPolicy(w, r, bucket, meta.ActionMultipartUpload, objectKey) {
		return
	}

	if token == nil || upload.InitiatedBy != token.AccountID {
		writeS3Error(w, r, http.StatusForbidden, S3ErrAccessDenied, "Access denied", resource)
		return
	}

	if upload.State != "initiated" && upload.State != "active" {
		writeS3Error(w, r, http.StatusBadRequest, S3ErrInvalidArgument, "Upload is not active", resource)
		return
	}

	// Reject oversized parts before reading the body when Content-Length is known.
	maxSize := h.objops.MaxObjectSize()
	if maxSize > 0 && r.ContentLength > maxSize {
		h.log.Warn("upload part content-length exceeds max size",
			"upload", uploadID, "part", partNumber, "content_length", r.ContentLength, "max", maxSize)
		writeS3Error(w, r, http.StatusBadRequest, s3ErrEntityTooLarge,
			"Your proposed upload exceeds the maximum allowed object size", resource)
		return
	}

	// Write part to disk. The same ceiling that guards PutObject applies per
	// part — otherwise multipart would be a trivial bypass of the size limit.
	// Read at most max+1 bytes so we can tell "at the limit" from "over it".
	var src io.Reader = r.Body
	if maxSize > 0 {
		src = io.LimitReader(r.Body, maxSize+1)
	}

	md5Hash := md5.New()
	body := verifier.Wrap(io.TeeReader(src, md5Hash))

	// Both refusals — over the ceiling, or a digest that does not describe the
	// bytes — run between the fsync and the rename, so a rejected part never
	// takes the place of the part it is retrying. See store.WriteVerifier.
	var seenSize int64
	verify := func(sha256Hex string, size int64) error {
		seenSize = size
		if maxSize > 0 && size > maxSize {
			return objops.ErrObjectTooLarge
		}
		return verifier.Verify(sha256Hex, hex.EncodeToString(md5Hash.Sum(nil)))
	}

	partToken := uuid.New().String()
	checksum, size, locationRef, err := h.store.WritePartVersionedVerified(uploadID, partNumber, partToken, body, verify)
	if err != nil {
		var chunkedErr *auth.ChunkedBodyError
		switch {
		case errors.Is(err, objops.ErrObjectTooLarge):
			h.log.Warn("upload part exceeds max size",
				"upload", uploadID, "part", partNumber, "size", seenSize, "max", maxSize)
			writeS3Error(w, r, http.StatusBadRequest, s3ErrEntityTooLarge,
				"Your proposed upload exceeds the maximum allowed object size", resource)
		case errors.Is(err, objops.ErrBadDigest), errors.Is(err, objops.ErrInvalidDigest):
			// ErrInvalidDigest can only surface here from a trailing checksum,
			// which is shape-checked when it arrives after the data.
			h.log.Warn("upload part checksum mismatch, nothing written",
				"err", err, "upload", uploadID, "part", partNumber)
			h.writeChecksumError(w, r, err, resource)
		case errors.As(err, &chunkedErr):
			// The aws-chunked decoder refused the part — a chunk signature that
			// does not verify, or framing that does not parse — before the
			// store renamed it, so the part it retries is untouched.
			h.log.Warn("upload part aws-chunked body rejected, nothing written",
				"err", err, "upload", uploadID, "part", partNumber)
			h.writeChunkedBodyError(w, r, err, resource)
		default:
			h.log.Error("write part", "err", err, "upload", uploadID, "part", partNumber)
			writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Failed to write part", resource)
		}
		return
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
		if errors.Is(err, meta.ErrUploadNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "Upload not found", resource)
			return
		}
		if errors.Is(err, meta.ErrUploadNotActive) {
			writeS3Error(w, r, http.StatusBadRequest, S3ErrInvalidArgument, "Upload is not active", resource)
			return
		}
		h.log.Error("add part meta", "err", err, "upload", uploadID, "part", partNumber)
		writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Failed to register part", resource)
		return
	}

	if replaced && replacedToken != "" && replacedToken != partToken {
		if oldLoc, locErr := store.PartPathVersioned(uploadID, partNumber, replacedToken); locErr == nil {
			if delErr := h.store.DeleteObject(oldLoc); delErr != nil {
				h.log.Warn("cleanup replaced part", "err", delErr, "upload", uploadID, "part", partNumber, "location", oldLoc)
			}
		}
	}

	w.Header().Set("ETag", formatETag(etag))
	setChecksumHeader(w, checksum)
	setDeclaredChecksumHeader(w, verifier)
	w.WriteHeader(http.StatusOK)
}

// handleCompleteMultipartUpload handles POST /<bucket>/<key>?uploadId=X
func (h *Handler) handleCompleteMultipartUpload(w http.ResponseWriter, r *http.Request, bucketName, objectKey, uploadID string) {
	token, ok := h.requireAuth(r, w, meta.ActionMultipartComplete, bucketName, objectKey)
	if !ok {
		return
	}

	resource := "/" + bucketName + "/" + objectKey

	// multipartUploadForRequest already loaded the upload record — reuse it
	// instead of issuing a second GetMultipartUpload for the ownership check.
	bucket, existing, ok := h.multipartUploadForRequest(w, r, bucketName, objectKey, uploadID)
	if !ok {
		return
	}
	if h.denyMultipartPolicy(w, r, bucket, meta.ActionMultipartComplete, objectKey) {
		return
	}
	if token == nil || existing.InitiatedBy != token.AccountID {
		writeS3Error(w, r, http.StatusForbidden, S3ErrAccessDenied, "Access denied", resource)
		return
	}

	// A checksum declared here describes the ASSEMBLED object, and S3 computes
	// it by composing the part digests rather than by hashing the result. jay
	// does not implement that composition, so the header gets 501 like every
	// other unimplemented S3 feature, never a 200 over a verification that did
	// not happen. The AWS CLI does not send it.
	for _, candidate := range checksumValueHeaders {
		if strings.TrimSpace(r.Header.Get(candidate.header)) == "" {
			continue
		}
		writeS3Error(w, r, http.StatusNotImplemented, S3ErrNotImplemented,
			"Whole-object checksum verification on CompleteMultipartUpload is not implemented; "+
				"jay verifies each part instead", resource)
		return
	}

	if r.ContentLength > maxCompleteXMLBody {
		writeS3Error(w, r, http.StatusBadRequest, s3ErrMalformedXML,
			"CompleteMultipartUpload request body exceeds maximum allowed size", resource)
		return
	}

	var xmlBody []byte
	if r.Body != nil {
		var err error
		xmlBody, err = io.ReadAll(io.LimitReader(r.Body, maxCompleteXMLBody+1))
		if err != nil {
			writeS3Error(w, r, http.StatusBadRequest, S3ErrInvalidArgument, "Invalid request body", resource)
			return
		}
		if len(xmlBody) > maxCompleteXMLBody {
			writeS3Error(w, r, http.StatusBadRequest, s3ErrMalformedXML,
				"CompleteMultipartUpload request body exceeds maximum allowed size", resource)
			return
		}
	}

	// Parse request body
	var input CompleteMultipartUploadInput
	if err := xml.NewDecoder(bytes.NewReader(xmlBody)).Decode(&input); err != nil {
		writeS3Error(w, r, http.StatusBadRequest, s3ErrMalformedXML,
			"The XML you provided was not well-formed or did not validate against our published schema", resource)
		return
	}

	upload, storedParts, err := h.db.BeginCompleteMultipartUpload(uploadID)
	if err != nil {
		switch {
		case errors.Is(err, meta.ErrUploadNotFound):
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "Upload not found", resource)
		case errors.Is(err, meta.ErrUploadNotActive):
			writeS3Error(w, r, http.StatusConflict, s3ErrOperationAborted,
				"Upload is already completing or no longer active", resource)
		default:
			h.log.Error("begin complete multipart", "err", err, "upload", uploadID)
			writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Failed to complete upload", resource)
		}
		return
	}

	abortCompleting := func() {
		if abortErr := h.db.AbortCompletingMultipartUpload(uploadID); abortErr != nil {
			h.log.Warn("abort completing multipart upload", "err", abortErr, "upload_id", uploadID)
		}
	}

	// S3 validates that the ETag the client reports for each part matches the
	// one the server stored, and answers InvalidPart on mismatch. An empty
	// client ETag is tolerated (some minimal clients omit it).
	storedByNum := make(map[int]meta.MultipartPart, len(storedParts))
	for _, p := range storedParts {
		storedByNum[p.PartNumber] = p
	}

	seenPart := make(map[int]bool, len(input.Parts))
	finalParts := make([]meta.MultipartPart, 0, len(input.Parts))
	for _, p := range input.Parts {
		if p.PartNumber < 1 || p.PartNumber > meta.MaxMultipartParts {
			abortCompleting()
			writeS3Error(w, r, http.StatusBadRequest, s3ErrInvalidPart,
				"One or more of the specified parts could not be found or the ETag did not match", resource)
			return
		}
		stored, found := storedByNum[p.PartNumber]
		if !found {
			abortCompleting()
			writeS3Error(w, r, http.StatusBadRequest, s3ErrInvalidPart,
				"One or more of the specified parts could not be found or the ETag did not match", resource)
			return
		}
		if clientETag := normalizeETag(p.ETag); clientETag != "" && !strings.EqualFold(clientETag, stored.ETag) {
			abortCompleting()
			writeS3Error(w, r, http.StatusBadRequest, s3ErrInvalidPart,
				"One or more of the specified parts could not be found or the ETag did not match", resource)
			return
		}
		if !seenPart[p.PartNumber] {
			seenPart[p.PartNumber] = true
			finalParts = append(finalParts, stored)
		}
	}
	slices.SortFunc(finalParts, func(a, b meta.MultipartPart) int {
		return cmp.Compare(a.PartNumber, b.PartNumber)
	})

	maxSize := h.objops.MaxObjectSize()
	var totalSize int64
	for _, p := range finalParts {
		if p.Size < 0 || totalSize > math.MaxInt64-p.Size {
			abortCompleting()
			writeS3Error(w, r, http.StatusBadRequest, s3ErrEntityTooLarge,
				"Your proposed upload exceeds the maximum allowed object size", resource)
			return
		}
		totalSize += p.Size
	}
	if maxSize > 0 && totalSize > maxSize {
		abortCompleting()
		writeS3Error(w, r, http.StatusBadRequest, s3ErrEntityTooLarge,
			"Your proposed upload exceeds the maximum allowed object size", resource)
		return
	}

	// Assemble parts into final object using versioned part paths when a token is present.
	objectID := uuid.New().String()
	partLocations := make([]string, len(finalParts))
	for i, p := range finalParts {
		if p.Token != "" {
			loc, locErr := store.PartPathVersioned(uploadID, p.PartNumber, p.Token)
			if locErr != nil {
				abortCompleting()
				h.log.Error("invalid versioned part path", "err", locErr, "upload", uploadID, "part", p.PartNumber)
				writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Failed to assemble object", resource)
				return
			}
			partLocations[i] = loc
		} else {
			partLocations[i] = p.LocationRef
		}
	}

	checksum, size, locationRef, err := h.store.AssembleParts(bucket.ID, objectID, partLocations)
	if err != nil {
		abortCompleting()
		h.log.Error("assemble parts", "err", err, "upload", uploadID)
		writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Failed to assemble object", resource)
		return
	}
	if maxSize > 0 && size > maxSize {
		h.store.Cleanup(locationRef)
		abortCompleting()
		writeS3Error(w, r, http.StatusBadRequest, s3ErrEntityTooLarge,
			"Your proposed upload exceeds the maximum allowed object size", resource)
		return
	}

	// Compute multipart ETag: md5 of concatenated part md5s + "-N"
	etag := computeMultipartETag(finalParts)

	obj := &meta.Object{
		BucketID:        bucket.ID,
		Key:             objectKey,
		ObjectID:        objectID,
		State:           "active",
		SizeBytes:       size,
		ContentType:     upload.ContentType,
		ETag:            etag,
		ChecksumSHA256:  checksum,
		LocationRef:     locationRef,
		CreatedAt:       time.Now().UTC(),
		MetadataHeaders: upload.MetadataHeaders,
	}

	prev, err := h.db.PutObjectMeta(obj)
	if err != nil {
		h.store.Cleanup(locationRef)
		abortCompleting()
		h.log.Error("put object meta", "err", err, "upload", uploadID)
		writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Failed to store metadata", resource)
		return
	}

	if prev != nil && prev.LocationRef != locationRef {
		if err := h.store.DeleteObject(prev.LocationRef); err != nil {
			h.log.Warn("delete previous object version", "err", err, "location", prev.LocationRef)
		}
	}

	if err := h.db.MarkMultipartUploadCompleted(uploadID); err != nil {
		// The object is already durably committed at this point (PutObjectMeta
		// succeeded). If the upload record is no longer active — because a
		// concurrent Complete for the same uploadID won the race, or a retry
		// arrived after the record was deleted — failing with a 500 would be a
		// lie: the client's object IS in place. Complete is therefore treated
		// as idempotent from here on; we log and return the success response.
		// Any other error (bbolt failure) is still a real 500.
		if errors.Is(err, meta.ErrUploadNotActive) || errors.Is(err, meta.ErrUploadNotFound) {
			h.log.Warn("multipart upload already finalized by a concurrent complete; object committed, responding success",
				"err", err, "upload_id", uploadID, "bucket", bucketName, "key", objectKey)
		} else {
			h.log.Error("mark multipart completed", "err", err, "upload_id", uploadID)
			writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Failed to finalize upload", resource)
			return
		}
	}

	if h.metrics != nil {
		h.metrics.PutObjectTotal.Add(1)
		h.metrics.BytesUploaded.Add(size)
	}

	// Cleanup parts (best-effort)
	if err := h.store.CleanupUploadParts(uploadID); err != nil {
		h.log.Warn("cleanup upload parts", "err", err, "upload_id", uploadID)
	}
	if err := h.db.DeleteMultipartUpload(uploadID); err != nil {
		h.log.Warn("delete multipart upload record", "err", err, "upload_id", uploadID)
	}

	writeXML(w, r, http.StatusOK, CompleteMultipartUploadResult{
		XMLNS:    s3Namespace,
		Location: fmt.Sprintf("/%s/%s", bucketName, objectKey),
		Bucket:   bucketName,
		Key:      objectKey,
		ETag:     formatETag(etag),
	})
}

// handleAbortMultipartUpload handles DELETE /<bucket>/<key>?uploadId=X
func (h *Handler) handleAbortMultipartUpload(w http.ResponseWriter, r *http.Request, bucketName, objectKey, uploadID string) {
	token, ok := h.requireAuth(r, w, meta.ActionMultipartAbort, bucketName, objectKey)
	if !ok {
		return
	}

	bucket, existing, ok := h.multipartUploadForRequest(w, r, bucketName, objectKey, uploadID)
	if !ok {
		return
	}
	if h.denyMultipartPolicy(w, r, bucket, meta.ActionMultipartAbort, objectKey) {
		return
	}
	if token == nil || existing.InitiatedBy != token.AccountID {
		writeS3Error(w, r, http.StatusForbidden, S3ErrAccessDenied, "Access denied", "/"+bucketName+"/"+objectKey)
		return
	}

	upload, err := h.db.AbortMultipartUpload(uploadID)
	if err != nil {
		// ErrUploadNotActive means the upload was already completed (or already
		// aborted): there is no active upload left to abort, and its parts must
		// not be touched — the completed object may still reference them mid
		// cleanup. S3 answers NoSuchUpload in that situation.
		if errors.Is(err, meta.ErrUploadNotFound) || errors.Is(err, meta.ErrUploadNotActive) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "Upload not found", "/"+bucketName+"/"+objectKey)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError, "Internal error", "/"+bucketName+"/"+objectKey)
		return
	}

	// Cleanup part files (best-effort)
	if err := h.store.CleanupUploadParts(upload.UploadID); err != nil {
		h.log.Warn("cleanup upload parts", "err", err, "upload_id", upload.UploadID)
	}
	if err := h.db.DeleteMultipartUpload(uploadID); err != nil {
		h.log.Warn("delete multipart upload record", "err", err, "upload_id", uploadID)
	}

	w.WriteHeader(http.StatusNoContent)
}

// handleListParts handles GET /<bucket>/<key>?uploadId=X
func (h *Handler) handleListParts(w http.ResponseWriter, r *http.Request, bucketName, objectKey, uploadID string) {
	token, ok := h.requireAuth(r, w, meta.ActionMultipartUpload, bucketName, objectKey)
	if !ok {
		return
	}

	resource := "/" + bucketName + "/" + objectKey
	q := r.URL.Query()

	maxParts := defaultMaxParts
	if raw := q.Get("max-parts"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeS3Error(w, r, http.StatusBadRequest, S3ErrInvalidArgument,
				"Invalid max-parts", resource)
			return
		}
		maxParts = min(n, defaultMaxParts)
	}

	partNumberMarker := 0
	if raw := q.Get("part-number-marker"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeS3Error(w, r, http.StatusBadRequest, S3ErrInvalidArgument,
				"Invalid part-number-marker", resource)
			return
		}
		partNumberMarker = n
	}

	bucket, upload, ok := h.multipartUploadForRequest(w, r, bucketName, objectKey, uploadID)
	if !ok {
		return
	}
	if h.denyMultipartPolicy(w, r, bucket, meta.ActionMultipartUpload, objectKey) {
		return
	}
	if token == nil || upload.InitiatedBy != token.AccountID {
		writeS3Error(w, r, http.StatusForbidden, S3ErrAccessDenied, "Access denied", resource)
		return
	}

	sorted := slices.Clone(upload.Parts)
	slices.SortFunc(sorted, func(a, b meta.MultipartPart) int {
		return cmp.Compare(a.PartNumber, b.PartNumber)
	})

	result := listPartsResult{
		XMLNS:            s3Namespace,
		Bucket:           bucketName,
		Key:              objectKey,
		UploadID:         uploadID,
		PartNumberMarker: partNumberMarker,
		MaxParts:         maxParts,
	}

	for _, p := range sorted {
		if p.PartNumber <= partNumberMarker {
			continue
		}
		if len(result.Parts) >= maxParts {
			result.IsTruncated = true
			break
		}
		createdAt := p.CreatedAt
		if createdAt.IsZero() {
			createdAt = upload.CreatedAt
		}
		result.Parts = append(result.Parts, S3Part{
			PartNumber:   p.PartNumber,
			LastModified: formatS3Time(createdAt),
			ETag:         formatETag(p.ETag),
			Size:         p.Size,
		})
	}
	if result.IsTruncated && len(result.Parts) > 0 {
		result.NextPartNumberMarker = result.Parts[len(result.Parts)-1].PartNumber
	}

	writeXML(w, r, http.StatusOK, result)
}

func computeMultipartETag(parts []meta.MultipartPart) string {
	h := md5.New()
	for _, p := range parts {
		partMD5, _ := hex.DecodeString(p.ETag)
		h.Write(partMD5)
	}
	return fmt.Sprintf("%s-%d", hex.EncodeToString(h.Sum(nil)), len(parts))
}

// extractUserMetadataHeaders collects and sanitizes x-amz-meta-* headers from
// an HTTP request so stored user metadata matches PutObject behavior.
func extractUserMetadataHeaders(headers http.Header) map[string]string {
	var userMeta map[string]string
	for k, v := range headers {
		lk := strings.ToLower(k)
		if !strings.HasPrefix(lk, "x-amz-meta-") || len(v) == 0 {
			continue
		}
		if sk, ok := sanitizeHeaderKey(lk); ok && strings.HasPrefix(sk, "x-amz-meta-") {
			if userMeta == nil {
				userMeta = make(map[string]string)
			}
			userMeta[sk] = sanitizeHeaderValue(v[0])
		}
	}
	return userMeta
}
