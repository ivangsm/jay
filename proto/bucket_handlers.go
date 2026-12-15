// Package proto implements jay's native binary TCP protocol and its Go client.
//
// It exists alongside the S3-compatible HTTP API because a Go caller in the same
// datacentre pays for HTTP's framing, header parsing and XML for nothing. The
// native protocol is length-prefixed binary over a persistent connection, and
// falco is its only consumer in this stack.
package proto

import (
	"errors"
	"time"
	"uuid"

	"github.com/ivangsm/jay/meta"
)

func (h *connHandler) handleCreateBucket(req *request) error {
	bucket, err := DecodeBucket(req.meta)
	if err != nil {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	if err := h.auth.Authorize(h.token, meta.ActionBucketWriteMeta, bucket, ""); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}
	if len(h.token.PrefixScope) > 0 {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	if !meta.ValidBucketName(bucket) {
		return h.writeError(StatusBadRequest, req.streamID, "invalid bucket name", "InvalidBucketName")
	}

	b := &meta.Bucket{
		ID:             uuid.New().String(),
		Name:           bucket,
		OwnerAccountID: h.token.AccountID,
		Visibility:     meta.VisibilityPrivate,
		Status:         "active",
	}

	if err := h.db.CreateBucket(b); err != nil {
		if errors.Is(err, meta.ErrBucketExists) {
			return h.writeError(StatusConflict, req.streamID, "bucket already exists", "BucketAlreadyExists")
		}
		h.log.Error("create bucket", "err", err)
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	if err := h.store.EnsureBucketDir(b.ID); err != nil {
		h.log.Error("ensure bucket dir", "err", err, "bucket", b.Name)
	}

	if h.metrics != nil {
		h.metrics.CreateBucketTotal.Add(1)
	}

	resp, encErr := EncodeBucketInfo(b.ID, b.Name, b.CreatedAt.Format(time.RFC3339), b.Visibility)
	return h.writeEncoded(StatusOK, req.streamID, resp, encErr)
}

func (h *connHandler) handleDeleteBucket(req *request) error {
	bucket, err := DecodeBucket(req.meta)
	if err != nil {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	if err := h.auth.Authorize(h.token, meta.ActionBucketWriteMeta, bucket, ""); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}
	if len(h.token.PrefixScope) > 0 {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	bkt, err := h.db.GetBucket(bucket)
	if err != nil {
		if errors.Is(err, meta.ErrBucketNotFound) {
			return h.writeError(StatusNotFound, req.streamID, "bucket not found", "NoSuchBucket")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	// Token scope alone is not enough to destroy a bucket owned by another
	// account — mirrors the HTTP handler (api/bucket_handlers.go).
	if err := h.authorizeBucketAccess(bkt, meta.ActionBucketWriteMeta, ""); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	if err := h.db.DeleteBucket(bucket); err != nil {
		if errors.Is(err, meta.ErrBucketNotEmpty) {
			return h.writeError(StatusConflict, req.streamID, "bucket is not empty", "BucketNotEmpty")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	if err := h.store.RemoveBucketDir(bkt.ID); err != nil {
		h.log.Error("remove bucket dir", "err", err, "bucket", bucket)
	}

	if h.metrics != nil {
		h.metrics.DeleteBucketTotal.Add(1)
	}

	return h.writeResponse(StatusOK, req.streamID, nil, nil, 0)
}

func (h *connHandler) handleHeadBucket(req *request) error {
	bucket, err := DecodeBucket(req.meta)
	if err != nil {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	if err := h.auth.Authorize(h.token, meta.ActionBucketReadMeta, bucket, ""); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	bkt, err := h.db.GetBucket(bucket)
	if err != nil {
		if errors.Is(err, meta.ErrBucketNotFound) {
			return h.writeError(StatusNotFound, req.streamID, "bucket not found", "NoSuchBucket")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	// Reading another account's bucket metadata requires ownership (or an
	// explicit BucketScope) — mirrors the HTTP handler.
	if err := h.authorizeBucketAccess(bkt, meta.ActionBucketReadMeta, ""); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	resp, encErr := EncodeBucketInfo(bkt.ID, bkt.Name, bkt.CreatedAt.Format(time.RFC3339), bkt.Visibility)
	return h.writeEncoded(StatusOK, req.streamID, resp, encErr)
}

func (h *connHandler) handleListBuckets(req *request) error {
	if err := h.auth.Authorize(h.token, meta.ActionBucketList, "", ""); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	buckets, err := h.db.ListBuckets(h.token.AccountID)
	if err != nil {
		h.log.Error("list buckets", "err", err)
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	names := make([]string, len(buckets))
	createdAts := make([]string, len(buckets))
	for i, b := range buckets {
		names[i] = b.Name
		createdAts[i] = b.CreatedAt.Format(time.RFC3339)
	}

	resp, encErr := EncodeBucketList(names, createdAts)
	return h.writeEncoded(StatusOK, req.streamID, resp, encErr)
}
