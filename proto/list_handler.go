package proto

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ivangsm/jay/auth"
	"github.com/ivangsm/jay/meta"
)

func (h *connHandler) handleListObjects(req *request) error {
	bucket, prefix, delimiter, startAfter, maxKeys, err := DecodeListObjectsRequest(req.meta)
	if err != nil {
		return h.writeError(StatusBadRequest, req.streamID, "invalid request", "InvalidArgument")
	}

	if err := h.auth.Authorize(h.token, meta.ActionObjectList, bucket, ""); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}

	bkt, err := h.db.GetBucket(bucket)
	if err != nil {
		if errors.Is(err, meta.ErrBucketNotFound) {
			return h.writeError(StatusNotFound, req.streamID, "bucket not found", "NoSuchBucket")
		}
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	if err := h.authorizeBucketAccess(bkt, meta.ActionObjectList, ""); err != nil {
		return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
	}
	if prefix != "" {
		if err := h.authorizeBucketPolicyDeny(bkt, meta.ActionObjectList, prefix); err != nil {
			return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
		}
	}

	if maxKeys <= 0 {
		maxKeys = 1000
	}
	if maxKeys > 10000 {
		maxKeys = 10000
	}

	var policy *auth.BucketPolicy
	if len(bkt.PolicyJSON) > 0 {
		var perr error
		policy, perr = auth.ParsePolicy(bkt.PolicyJSON)
		if perr != nil {
			if h.log != nil {
				h.log.Warn("list objects: malformed bucket policy, failing closed", "bucket", bucket, "err", perr)
			}
			return h.writeError(StatusForbidden, req.streamID, "access denied", "AccessDenied")
		}
	}

	result, err := h.listFilteredObjects(bkt.ID, prefix, delimiter, startAfter, maxKeys, h.token.PrefixScope, policy, h.token.TokenID, h.sourceIP)
	if err != nil {
		h.log.Error("list objects", "err", err)
		return h.writeError(StatusInternal, req.streamID, "internal error", "InternalError")
	}

	entries := make([]ListObjectEntry, len(result.Objects))
	for i, obj := range result.Objects {
		entries[i] = ListObjectEntry{
			Key:            obj.Key,
			Size:           obj.SizeBytes,
			ETag:           obj.ETag,
			ChecksumSHA256: obj.ChecksumSHA256,
			// Same formatting as HeadObject and GetObject. Not the literal
			// layout "2006-01-02T15:04:05Z": that stamps a "Z" on whatever
			// zone the value carries instead of converting to UTC.
			LastModified: obj.UpdatedAt.UTC().Format(time.RFC3339),
			ContentType:  obj.ContentType,
		}
	}

	resp, encErr := EncodeListObjectsResponse(entries, result.CommonPrefixes, result.IsTruncated, result.NextStartAfter)
	if encErr != nil || len(resp) > MaxMetaSize {
		var trimErr error
		resp, trimErr = trimListObjectsResponse(entries, result.CommonPrefixes, MaxMetaSize)
		if trimErr != nil {
			encErr = trimErr
		} else {
			encErr = nil
		}
	}

	if h.metrics != nil {
		h.metrics.ListObjectsTotal.Add(1)
	}

	return h.writeEncoded(StatusOK, req.streamID, resp, encErr)
}

func listEntryWireSize(o ListObjectEntry) int {
	return 18 + len(o.Key) + len(o.ETag) + len(o.ChecksumSHA256) + len(o.LastModified) + len(o.ContentType)
}

// trimListObjectsResponse trims entries and commonPrefixes in lexicographical
// order so the encoded response fits within maxBytes, setting IsTruncated=true
// and NextStartAfter to the last included key.
func trimListObjectsResponse(entries []ListObjectEntry, commonPrefixes []string, maxBytes int) ([]byte, error) {
	// Empty ListObjectsResponse overhead: 2 (objects count) + 2 (prefixes count) + 1 (isTruncated) + 2 (nextStartAfter len).
	const baseSize = 7

	ni, mj := 0, 0
	itemsBytes := 0
	lastKey := ""

	for ni < len(entries) || mj < len(commonPrefixes) {
		takeEntry := false
		if ni < len(entries) && (mj >= len(commonPrefixes) || entries[ni].Key <= commonPrefixes[mj]) {
			takeEntry = true
		}

		var candSize int
		var candKey string
		if takeEntry {
			if ni >= maxWireCount {
				break
			}
			candSize = listEntryWireSize(entries[ni])
			candKey = entries[ni].Key
		} else {
			if mj >= maxWireCount {
				break
			}
			candSize = 2 + len(commonPrefixes[mj])
			candKey = commonPrefixes[mj]
		}

		if baseSize+itemsBytes+candSize+len(candKey) > maxBytes {
			break
		}
		itemsBytes += candSize
		lastKey = candKey
		if takeEntry {
			ni++
		} else {
			mj++
		}
	}

	resp, err := EncodeListObjectsResponse(entries[:ni], commonPrefixes[:mj], true, lastKey)
	for (err != nil || len(resp) > maxBytes) && (ni > 0 || mj > 0) {
		if ni > 0 && (mj == 0 || entries[ni-1].Key >= commonPrefixes[mj-1]) {
			ni--
		} else {
			mj--
		}
		lastKey = ""
		if ni > 0 {
			lastKey = entries[ni-1].Key
		}
		if mj > 0 && commonPrefixes[mj-1] > lastKey {
			lastKey = commonPrefixes[mj-1]
		}
		resp, err = EncodeListObjectsResponse(entries[:ni], commonPrefixes[:mj], true, lastKey)
	}
	return resp, err
}

func (h *connHandler) listFilteredObjects(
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

func withinPrefixScope(scope []string, key string) bool {
	if len(scope) == 0 {
		return true
	}
	return slices.ContainsFunc(scope, func(p string) bool {
		return strings.HasPrefix(key, p)
	})
}

func prefixOverlapsScope(scope []string, prefix string) bool {
	if len(scope) == 0 || prefix == "" {
		return true
	}
	return slices.ContainsFunc(scope, func(p string) bool {
		return strings.HasPrefix(prefix, p) || strings.HasPrefix(p, prefix)
	})
}
