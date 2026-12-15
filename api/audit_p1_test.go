package api

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ivangsm/jay/maintenance"
	"github.com/ivangsm/jay/meta"
)

func TestListObjectsV2_PrefixScope_FiltersKeysAndCommonPrefixes(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "scoped-list")

	for _, k := range []string{"aaa/1.txt", "aaa/2.txt", "aaa/3.txt", "public/a.txt", "public/sub/b.txt", "zzz/secret.txt"} {
		putObjectForTest(t, h, tok, secret, "scoped-list", k, "data")
	}

	scoped, scopedSecret := scopedToken(t, db, tok.AccountID, "list-scoped",
		meta.AllActions, nil, []string{"public/"})
	scopedAuth := authHeader(scoped, scopedSecret)

	// Unfiltered listing with small max-keys must skip out-of-scope aaa/* and
	// still return public/* entries.
	w := do(t, h, scopedAuth, http.MethodGet, "/scoped-list?list-type=2&max-keys=2", "")
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var res ListBucketResult
	if err := xml.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(res.Contents) != 2 || res.Contents[0].Key != "public/a.txt" || res.Contents[1].Key != "public/sub/b.txt" {
		t.Fatalf("unexpected contents for PrefixScope: %+v", res.Contents)
	}

	// Delimited listing at root must not expose aaa/ or zzz/ common prefixes.
	w = do(t, h, scopedAuth, http.MethodGet, "/scoped-list?list-type=2&delimiter=/", "")
	if w.Code != http.StatusOK {
		t.Fatalf("delimited list want 200, got %d: %s", w.Code, w.Body.String())
	}
	res = ListBucketResult{}
	if err := xml.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal delimited: %v", err)
	}
	if len(res.Contents) != 0 || len(res.CommonPrefixes) != 1 || res.CommonPrefixes[0].Prefix != "public/" {
		t.Fatalf("unexpected delimited result: contents=%+v prefixes=%+v", res.Contents, res.CommonPrefixes)
	}

	// Explicitly requesting an out-of-scope prefix returns zero objects.
	w = do(t, h, scopedAuth, http.MethodGet, "/scoped-list?list-type=2&prefix=aaa/", "")
	if w.Code != http.StatusOK {
		t.Fatalf("out-of-scope prefix list want 200, got %d: %s", w.Code, w.Body.String())
	}
	res = ListBucketResult{}
	if err := xml.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal out-of-scope: %v", err)
	}
	if len(res.Contents) != 0 || len(res.CommonPrefixes) != 0 {
		t.Fatalf("expected empty listing for out-of-scope prefix, got %+v", res)
	}
}

func TestBucketPolicyDeny_ListStatsAndBucketHandlers(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	authz := authHeader(tok, secret)
	b := createBucketForTest(t, db, tok.AccountID, "deny-bucket")
	putObjectForTest(t, h, tok, secret, "deny-bucket", "public/ok.txt", "ok")
	putObjectForTest(t, h, tok, secret, "deny-bucket", "secret/hidden.txt", "hidden")

	// Prefix-scoped deny on object:list (with whitespace around Effect).
	prefixDeny := json.RawMessage(`{"version":"1","statements":[{"effect":" Deny ","actions":["object:list"],"prefixes":["secret/"],"subjects":["*"]}]}`)
	if err := db.UpdateBucketPolicy("deny-bucket", prefixDeny); err != nil {
		t.Fatalf("UpdateBucketPolicy: %v", err)
	}

	// Listing with denied prefix -> 403.
	if w := do(t, h, authz, http.MethodGet, "/deny-bucket?list-type=2&prefix=secret/", ""); w.Code != http.StatusForbidden {
		t.Fatalf("list denied prefix want 403, got %d: %s", w.Code, w.Body.String())
	}

	// Unfiltered listing omits secret/hidden.txt.
	w := do(t, h, authz, http.MethodGet, "/deny-bucket?list-type=2", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list unfiltered want 200, got %d: %s", w.Code, w.Body.String())
	}
	var listRes ListBucketResult
	if err := xml.Unmarshal(w.Body.Bytes(), &listRes); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(listRes.Contents) != 1 || listRes.Contents[0].Key != "public/ok.txt" {
		t.Fatalf("expected only public/ok.txt, got %+v", listRes.Contents)
	}

	// ListMultipartUploads also honors prefix-scoped deny.
	startUpload(t, h, authz, "deny-bucket", "public/up.bin")
	startUpload(t, h, authz, "deny-bucket", "secret/up.bin")
	if w := do(t, h, authz, http.MethodGet, "/deny-bucket?uploads&prefix=secret/", ""); w.Code != http.StatusForbidden {
		t.Fatalf("uploads denied prefix want 403, got %d: %s", w.Code, w.Body.String())
	}
	gotUploads := uploadKeys(listUploads(t, h, authz, "deny-bucket", ""))
	if len(gotUploads) != 1 || gotUploads[0] != "public/up.bin" {
		t.Fatalf("uploads leaked denied prefix: %v", gotUploads)
	}

	// Bucket-wide Deny on bucket:read-meta, bucket:write-meta, object:list.
	fullDeny := json.RawMessage(`{"version":"1","statements":[{"effect":" Deny ","actions":["object:list","bucket:read-meta","bucket:write-meta"],"subjects":["*"]}]}`)
	if err := db.UpdateBucketPolicy("deny-bucket", fullDeny); err != nil {
		t.Fatalf("UpdateBucketPolicy fullDeny: %v", err)
	}
	// Also test public-read bucket with Deny on object:list for anonymous caller.
	if err := db.UpdateBucketVisibility("deny-bucket", meta.VisibilityPublicRead); err != nil {
		t.Fatalf("UpdateBucketVisibility: %v", err)
	}
	_ = b

	if w := do(t, h, authz, http.MethodGet, "/_stats/deny-bucket", ""); w.Code != http.StatusForbidden {
		t.Fatalf("stats with Deny policy want 403, got %d: %s", w.Code, w.Body.String())
	}
	if w := do(t, h, authz, http.MethodHead, "/deny-bucket", ""); w.Code != http.StatusForbidden {
		t.Fatalf("HEAD bucket with Deny policy want 403, got %d", w.Code)
	}
	if w := do(t, h, authz, http.MethodGet, "/deny-bucket?location", ""); w.Code != http.StatusForbidden {
		t.Fatalf("GET ?location with Deny policy want 403, got %d: %s", w.Code, w.Body.String())
	}
	if w := do(t, h, authz, http.MethodDelete, "/deny-bucket", ""); w.Code != http.StatusForbidden {
		t.Fatalf("DELETE bucket with Deny policy want 403, got %d: %s", w.Code, w.Body.String())
	}
	if w := do(t, h, authz, http.MethodGet, "/deny-bucket?list-type=2", ""); w.Code != http.StatusForbidden {
		t.Fatalf("list with Deny policy want 403, got %d: %s", w.Code, w.Body.String())
	}
	if w := do(t, h, "", http.MethodGet, "/deny-bucket?list-type=2", ""); w.Code != http.StatusForbidden {
		t.Fatalf("anonymous public-read list with Deny policy want 403, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPrefixScope_StatsAndBucketCreateDeleteDenied(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	createBucketForTest(t, db, tok.AccountID, "ps-bkt")
	putObjectForTest(t, h, tok, secret, "ps-bkt", "private/secret.txt", "12345")

	scoped, scopedSecret := scopedToken(t, db, tok.AccountID, "ps-tok",
		meta.AllActions, nil, []string{"public/"})
	scopedAuth := authHeader(scoped, scopedSecret)

	if w := do(t, h, scopedAuth, http.MethodGet, "/_stats/ps-bkt", ""); w.Code != http.StatusForbidden {
		t.Fatalf("PrefixScope stats want 403, got %d: %s", w.Code, w.Body.String())
	}
	if w := do(t, h, scopedAuth, http.MethodPut, "/new-scoped-bkt", ""); w.Code != http.StatusForbidden {
		t.Fatalf("PrefixScope create bucket want 403, got %d: %s", w.Code, w.Body.String())
	}
	if w := do(t, h, scopedAuth, http.MethodDelete, "/ps-bkt", ""); w.Code != http.StatusForbidden {
		t.Fatalf("PrefixScope delete bucket want 403, got %d: %s", w.Code, w.Body.String())
	}
}

func TestClientIP_XFFRightmostUntrusted(t *testing.T) {
	cases := []struct {
		name  string
		trust bool
		peer  string
		xff   string
		want  string
	}{
		{
			name:  "untrusted config ignores XFF",
			trust: false,
			peer:  "127.0.0.1:1234",
			xff:   "1.2.3.4, 5.6.7.8",
			want:  "127.0.0.1",
		},
		{
			name:  "public peer ignores XFF even when enabled",
			trust: true,
			peer:  "203.0.113.9:1234",
			xff:   "1.2.3.4, 5.6.7.8",
			want:  "203.0.113.9",
		},
		{
			name:  "trusted peer selects rightmost untrusted IP",
			trust: true,
			peer:  "127.0.0.1:1234",
			xff:   "1.2.3.4, 5.6.7.8",
			want:  "5.6.7.8",
		},
		{
			name:  "trusted peer skips trailing internal proxy hops",
			trust: true,
			peer:  "10.0.0.10:1234",
			xff:   "1.2.3.4, 198.51.100.7, 10.0.0.5",
			want:  "198.51.100.7",
		},
		{
			name:  "all private hops falls back to rightmost valid IP",
			trust: true,
			peer:  "127.0.0.1:1234",
			xff:   "10.0.0.1, 10.0.0.2",
			want:  "10.0.0.2",
		},
		{
			name:  "malformed XFF entries skipped",
			trust: true,
			peer:  "127.0.0.1:1234",
			xff:   "not-an-ip, 198.51.100.8, bogus",
			want:  "198.51.100.8",
		},
		{
			name:  "only malformed XFF falls back to peer",
			trust: true,
			peer:  "127.0.0.1:1234",
			xff:   "not-an-ip",
			want:  "127.0.0.1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.peer
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := clientIP(r, tc.trust); got != tc.want {
				t.Fatalf("clientIP = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestHandlerClose_IdempotentAndNilSafe(t *testing.T) {
	var nilH *Handler
	nilH.Close()

	h, db, _, _ := fullSetupTestHandler(t)
	hWithRL := NewHandler(db, h.store, h.auth, testLogger(), maintenance.NewMetrics(), "", &RateLimiterConfig{Rate: 10, Burst: 10})
	hWithRL.Close()
	hWithRL.Close()
}

type trackingReader struct {
	data   string
	readN  int
	called bool
}

func (tr *trackingReader) Read(p []byte) (int, error) {
	tr.called = true
	if tr.readN >= len(tr.data) {
		return 0, errors.New("eof")
	}
	n := copy(p, tr.data[tr.readN:])
	tr.readN += n
	return n, nil
}
func (tr *trackingReader) Close() error { return nil }

func TestCreateBucket_DrainsBodyOnlyAfterAuth(t *testing.T) {
	h, _, _, _ := fullSetupTestHandler(t)

	body := &trackingReader{data: strings.Repeat("x", 1024)}
	req := httptest.NewRequest(http.MethodPut, "/unauth-bkt", body)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d", w.Code)
	}
	if body.called {
		t.Fatal("CreateBucket read request body before authentication")
	}
}

func TestListObjectsV2_EncodingTypeURL(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	authz := authHeader(tok, secret)
	createBucketForTest(t, db, tok.AccountID, "enc-bkt")

	putObjectForTest(t, h, tok, secret, "enc-bkt", "dir/a%20b.txt", "1")
	putObjectForTest(t, h, tok, secret, "enc-bkt", "dir/c+d.txt", "2")
	putObjectForTest(t, h, tok, secret, "enc-bkt", "dir/sub/e%20f.txt", "3")

	// Reject unsupported encoding-type with 400 InvalidArgument.
	bad := do(t, h, authz, http.MethodGet, "/enc-bkt?list-type=2&encoding-type=xml", "")
	if bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), S3ErrInvalidArgument) {
		t.Fatalf("invalid encoding-type want 400 InvalidArgument, got %d: %s", bad.Code, bad.Body.String())
	}

	w := do(t, h, authz, http.MethodGet, "/enc-bkt?list-type=2&encoding-type=url&prefix=dir/&delimiter=/&start-after=dir/a%20b.txt&max-keys=1", "")
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var res ListBucketResult
	if err := xml.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, w.Body.String())
	}
	if res.EncodingType != "url" {
		t.Fatalf("EncodingType = %q, want %q", res.EncodingType, "url")
	}
	if res.Prefix != "dir%2F" || res.Delimiter != "%2F" || res.StartAfter != "dir%2Fa%20b.txt" {
		t.Fatalf("unexpected encoded request echo: prefix=%q delim=%q startAfter=%q", res.Prefix, res.Delimiter, res.StartAfter)
	}
	if len(res.Contents) != 1 || res.Contents[0].Key != "dir%2Fc%2Bd.txt" {
		t.Fatalf("unexpected encoded contents: %+v", res.Contents)
	}
	if !res.IsTruncated || res.NextContinuationToken != "dir%2Fc%2Bd.txt" {
		t.Fatalf("unexpected continuation: truncated=%v next=%q", res.IsTruncated, res.NextContinuationToken)
	}

	// Verify CommonPrefixes encoding.
	w2 := do(t, h, authz, http.MethodGet, "/enc-bkt?list-type=2&encoding-type=url&prefix=dir/&delimiter=/&continuation-token=dir%2Fc%2Bd.txt", "")
	if w2.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w2.Code, w2.Body.String())
	}
	var res2 ListBucketResult
	if err := xml.Unmarshal(w2.Body.Bytes(), &res2); err != nil {
		t.Fatalf("unmarshal page 2: %v", err)
	}
	if res2.ContinuationToken != "dir%2Fc%2Bd.txt" {
		t.Fatalf("ContinuationToken = %q, want encoded", res2.ContinuationToken)
	}
	if len(res2.CommonPrefixes) != 1 || res2.CommonPrefixes[0].Prefix != "dir%2Fsub%2F" {
		t.Fatalf("unexpected encoded CommonPrefixes: %+v", res2.CommonPrefixes)
	}
}

func TestWriteUserMetadataHeaders_SanitizesKeysAndValues(t *testing.T) {
	h, db, tok, secret := fullSetupTestHandler(t)
	authz := authHeader(tok, secret)
	b := createBucketForTest(t, db, tok.AccountID, "meta-bkt")
	putObjectForTest(t, h, tok, secret, "meta-bkt", "obj.txt", "hello")

	// Inject poisoned MetadataHeaders directly into DB (simulating proto/legacy record).
	obj, err := db.GetObjectMeta(b.ID, "obj.txt")
	if err != nil {
		t.Fatalf("GetObjectMeta: %v", err)
	}
	obj.MetadataHeaders = map[string]string{
		"x-amz-meta-clean\r\n": "val\r\nX-Injected: evil\x00",
		"x-amz-meta-bad:name":  "ignored",
		"Set-Cookie":           "evil=1",
	}
	if _, err := db.PutObjectMeta(obj); err != nil {
		t.Fatalf("PutObjectMeta: %v", err)
	}

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := do(t, h, authz, method, "/meta-bkt/obj.txt", "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s want 200, got %d", method, w.Code)
		}
		if got := w.Header().Get("x-amz-meta-clean"); got != "valX-Injected: evil" {
			t.Fatalf("%s sanitized metadata header = %q, want %q", method, got, "valX-Injected: evil")
		}
		if w.Header().Get("X-Injected") != "" || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("%s injected forbidden headers: %v", method, w.Header())
		}
		if w.Header().Get("x-amz-meta-bad:name") != "" {
			t.Fatalf("%s emitted invalid header name", method)
		}
	}
}
