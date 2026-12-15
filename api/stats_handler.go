package api

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"

	"github.com/ivangsm/jay/meta"
)

// BucketStatsResponse is returned by GET /_stats/{name}.
type BucketStatsResponse struct {
	Bucket         string `json:"bucket"`
	ObjectCount    int64  `json:"object_count"`
	TotalSizeBytes int64  `json:"total_size_bytes"`
}

// handleBucketStats handles GET /_stats/{name}.
// Requires a regular token with the bucket:read-meta action.
// The "/_stats/" prefix is non-collidable with S3 bucket paths since Jay
// bucket names cannot start with an underscore (see api/bucket_handlers.go).
func (h *Handler) handleBucketStats(w http.ResponseWriter, r *http.Request, bucketName string) {
	token, b, ok := h.requireAuthBucket(r, w, meta.ActionBucketReadMeta, bucketName, "")
	if !ok {
		return
	}
	if token != nil && len(token.PrefixScope) > 0 {
		if h.metrics != nil {
			h.metrics.AuthFailures.Add(1)
		}
		writeS3Error(w, r, http.StatusForbidden, S3ErrAccessDenied, "Access denied", r.URL.Path)
		return
	}

	if b == nil {
		var err error
		b, err = h.db.GetBucket(bucketName)
		if err != nil {
			if errors.Is(err, meta.ErrBucketNotFound) {
				http.Error(w, `{"error":"bucket not found"}`, http.StatusNotFound)
				return
			}
			h.log.Error("stats: get bucket", "err", err)
			http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
			return
		}
		if h.denyBucketPolicy(w, r, b, meta.ActionBucketReadMeta, "") {
			return
		}
	}

	count, total, err := h.db.BucketStats(b.ID)
	if err != nil {
		h.log.Error("stats: compute", "err", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := jsonv2.MarshalWrite(w, BucketStatsResponse{
		Bucket:         bucketName,
		ObjectCount:    count,
		TotalSizeBytes: total,
	}); err != nil {
		h.log.Error("stats: encode response", "err", err)
	}
}
