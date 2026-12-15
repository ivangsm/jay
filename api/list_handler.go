package api

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ivangsm/jay/auth"
	"github.com/ivangsm/jay/meta"
)

// handleListObjectsV2 handles GET /<bucket>?list-type=2
func (h *Handler) handleListObjectsV2(w http.ResponseWriter, r *http.Request, bucketName string) {
	token, bucket, ok := h.requireAuthBucket(r, w, meta.ActionObjectList, bucketName, "")
	if !ok {
		return
	}

	q := r.URL.Query()
	encodingType := q.Get("encoding-type")
	if encodingType != "" && encodingType != "url" {
		writeS3Error(w, r, http.StatusBadRequest, S3ErrInvalidArgument,
			"Invalid Encoding Method specified in Request", "/"+bucketName)
		return
	}
	encodeKey := keyEncoder(rawKey)
	if encodingType == "url" {
		encodeKey = urlEncodedKey
	}

	if bucket == nil {
		var err error
		bucket, err = h.db.GetBucket(bucketName)
		if err != nil {
			if errors.Is(err, meta.ErrBucketNotFound) {
				writeS3Error(w, r, http.StatusNotFound, S3ErrNoSuchBucket,
					"Bucket not found", "/"+bucketName)
				return
			}
			h.log.Error("get bucket", "err", err)
			writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError,
				"Internal error", "/"+bucketName)
			return
		}
		if h.denyBucketPolicy(w, r, bucket, meta.ActionObjectList, "") {
			return
		}
	}

	prefix := q.Get("prefix")
	if prefix != "" && h.denyBucketPolicy(w, r, bucket, meta.ActionObjectList, prefix) {
		return
	}

	delimiter := q.Get("delimiter")
	startAfter := q.Get("start-after")
	contToken := q.Get("continuation-token")
	if contToken != "" && startAfter == "" {
		startAfter = contToken
	}

	maxKeys := 1000
	if mk := q.Get("max-keys"); mk != "" {
		if n, err := strconv.Atoi(mk); err == nil && n > 0 {
			maxKeys = n
		}
	}
	if maxKeys > 10000 {
		maxKeys = 10000
	}

	var prefixScope []string
	tokenID := ""
	if token != nil {
		prefixScope = token.PrefixScope
		tokenID = token.TokenID
	}

	var policy *auth.BucketPolicy
	if len(bucket.PolicyJSON) > 0 {
		var err error
		policy, err = auth.ParsePolicy(bucket.PolicyJSON)
		if err != nil {
			h.log.Warn("list objects: malformed bucket policy, failing closed", "bucket", bucketName, "err", err)
			if h.metrics != nil {
				h.metrics.AuthFailures.Add(1)
			}
			writeS3Error(w, r, http.StatusForbidden, S3ErrAccessDenied, "Access denied", r.URL.Path)
			return
		}
	}

	result, err := h.listFilteredObjects(bucket.ID, prefix, delimiter, startAfter, maxKeys, prefixScope, policy, tokenID, clientIP(r, h.trustProxyHeaders))
	if err != nil {
		h.log.Error("list objects", "err", err, "bucket", bucketName)
		writeS3Error(w, r, http.StatusInternalServerError, S3ErrInternalError,
			"Internal error", "/"+bucketName)
		return
	}

	xmlResult := ListBucketResult{
		XMLNS:             s3Namespace,
		Name:              bucketName,
		Prefix:            encodeKey(prefix),
		Delimiter:         encodeKey(delimiter),
		MaxKeys:           maxKeys,
		IsTruncated:       result.IsTruncated,
		KeyCount:          len(result.Objects) + len(result.CommonPrefixes),
		EncodingType:      encodingType,
		StartAfter:        encodeKey(q.Get("start-after")),
		ContinuationToken: encodeKey(contToken),
	}

	if result.IsTruncated && result.NextStartAfter != "" {
		xmlResult.NextContinuationToken = encodeKey(result.NextStartAfter)
	}

	for _, obj := range result.Objects {
		xmlResult.Contents = append(xmlResult.Contents, S3Content{
			Key:          encodeKey(obj.Key),
			LastModified: formatS3Time(obj.UpdatedAt),
			ETag:         formatETag(obj.ETag),
			Size:         obj.SizeBytes,
			StorageClass: "STANDARD",
		})
	}

	for _, cp := range result.CommonPrefixes {
		xmlResult.CommonPrefixes = append(xmlResult.CommonPrefixes, S3CommonPrefix{
			Prefix: encodeKey(cp),
		})
	}

	if h.metrics != nil {
		h.metrics.ListObjectsTotal.Add(1)
	}

	writeXML(w, r, http.StatusOK, xmlResult)
}

func (h *Handler) listFilteredObjects(
	bucketID, prefix, delimiter, startAfter string,
	maxKeys int,
	prefixScope []string,
	policy *auth.BucketPolicy,
	tokenID, srcIP string,
) (*meta.ListObjectsResult, error) {
	if len(prefixScope) > 0 && prefix != "" && !prefixOverlapsScope(prefixScope, prefix) {
		return &meta.ListObjectsResult{}, nil
	}
	if len(prefixScope) == 0 && policy == nil {
		return h.db.ListObjects(bucketID, prefix, delimiter, startAfter, maxKeys)
	}

	combined := &meta.ListObjectsResult{}
	seenPrefixes := make(map[string]struct{})
	cursor := startAfter

	for {
		remaining := maxKeys - (len(combined.Objects) + len(combined.CommonPrefixes))
		if remaining <= 0 {
			break
		}
		batch, err := h.db.ListObjects(bucketID, prefix, delimiter, cursor, remaining)
		if err != nil {
			return nil, err
		}

		for _, obj := range batch.Objects {
			if len(prefixScope) > 0 && !withinPrefixScope(prefixScope, obj.Key) {
				continue
			}
			if policy != nil && auth.EvaluatePolicyDeny(policy, tokenID, meta.ActionObjectList, obj.Key, srcIP) {
				continue
			}
			combined.Objects = append(combined.Objects, obj)
		}

		for _, cp := range batch.CommonPrefixes {
			if len(prefixScope) > 0 && !prefixOverlapsScope(prefixScope, cp) {
				continue
			}
			if policy != nil && auth.EvaluatePolicyDeny(policy, tokenID, meta.ActionObjectList, cp, srcIP) {
				continue
			}
			if _, dup := seenPrefixes[cp]; dup {
				continue
			}
			seenPrefixes[cp] = struct{}{}
			combined.CommonPrefixes = append(combined.CommonPrefixes, cp)
		}

		combined.IsTruncated = batch.IsTruncated
		combined.NextStartAfter = batch.NextStartAfter

		if !batch.IsTruncated || batch.NextStartAfter == "" || batch.NextStartAfter == cursor {
			break
		}
		cursor = batch.NextStartAfter
	}

	return combined, nil
}

// prefixOverlapsScope reports whether prefix (or a rolled-up common prefix)
// can lead to or fall inside at least one entry in scope.
func prefixOverlapsScope(scope []string, prefix string) bool {
	if len(scope) == 0 || prefix == "" {
		return true
	}
	return slices.ContainsFunc(scope, func(p string) bool {
		return strings.HasPrefix(prefix, p) || strings.HasPrefix(p, prefix)
	})
}
