package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ivangsm/jay/auth"
	"github.com/ivangsm/jay/meta"
)

// jay's own presigned URL form, HMAC'd with the server signing secret.
//
// It predates SigV4 query-string support (auth/presign_sigv4.go) and is kept
// because falco and `jay-admin presign` emit it. The two live side by side:
// withPresigned dispatches on which parameters are present, and no request can
// carry both without the SigV4 branch claiming it.

// presignedMetaParams are query parameters used by the presigned URL mechanism
// and excluded from the canonical query string that is signed.
var presignedMetaParams = map[string]bool{
	"X-Jay-Token":     true,
	"X-Jay-Expires":   true,
	"X-Jay-Signature": true,
}

// Presigned URL query params:
// X-Jay-Token=<token_id>
// X-Jay-Expires=<unix_timestamp>
// X-Jay-Signature=HMAC-SHA256(signing_secret, token_id + "\n" + method + "\n" + path + "\n" + query + "\n" + expires)

func computeSignature(signingSecret, tokenID, method, path, query, expires string) string {
	return computeSignatureWithHeaders(signingSecret, tokenID, method, path, query, expires, "")
}

func computeSignatureWithHeaders(signingSecret, tokenID, method, path, query, expires, headerBinding string) string {
	mac := hmac.New(sha256.New, []byte(signingSecret))
	mac.Write([]byte(tokenID + "\n" + method + "\n" + path + "\n" + query + "\n" + expires + headerBinding))
	return hex.EncodeToString(mac.Sum(nil))
}

// presignedHeaderBinding returns canonical header lines for sensitive copy and
// metadata-directive headers when any are present and non-empty on r. When none
// are set, it returns "" so existing X-Jay-* signatures without these headers
// remain byte-for-byte identical.
func presignedHeaderBinding(r *http.Request) string {
	var names []string
	seen := make(map[string]struct{})
	for k := range r.Header {
		lk := strings.ToLower(k)
		if lk == "x-amz-metadata-directive" || strings.HasPrefix(lk, "x-amz-copy-") {
			if _, ok := seen[lk]; ok {
				continue
			}
			if r.Header.Get(k) != "" {
				seen[lk] = struct{}{}
				names = append(names, lk)
			}
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		b.WriteByte('\n')
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(r.Header.Get(name))
	}
	return b.String()
}

// canonicalQuery builds a sorted query string from the given url.Values,
// excluding presigned-URL meta parameters (token, expires, signature).
func canonicalQuery(q url.Values) string {
	var keys []string
	for k := range q {
		if !presignedMetaParams[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		vals := q[k]
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

// PresignRequest authorizes r as tokenID for ttl using jay's own presigned
// form (X-Jay-Token, X-Jay-Expires, X-Jay-Signature), HMAC'd with
// signingSecret over r.Method, r.URL.Path and the canonical query — exactly
// what validatePresignedRequest checks. It rewrites r.URL.RawQuery.
//
// It refuses (error, r untouched) an empty secret or tokenID, a ttl <= 0 or
// over auth.MaxPresignExpiry, an r that carries an Authorization header, and
// an r whose query already has any X-Jay-* or X-Amz-* parameter.
//
// The refusals are deliberate: withPresigned ignores the X-Jay form when an
// Authorization header is present, and an X-Amz-* parameter would make the
// request a SigV4 presign instead, so a URL minted over either would never
// verify as the caller meant — or would let two credentials ride one request.
func PresignRequest(r *http.Request, signingSecret, tokenID string, ttl time.Duration) error {
	if r == nil || r.URL == nil {
		return errors.New("presign: nil request")
	}
	if signingSecret == "" {
		return errors.New("presign: empty signing secret")
	}
	if tokenID == "" {
		return errors.New("presign: empty token id")
	}
	if ttl <= 0 {
		return errors.New("presign: ttl must be positive")
	}
	if ttl > auth.MaxPresignExpiry {
		return errors.New("presign: ttl exceeds maximum of 7 days")
	}
	if r.Header.Get("Authorization") != "" {
		return errors.New("presign: request already carries an Authorization header")
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return errors.New("presign: malformed query string")
	}
	for k := range q {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-jay-") || strings.HasPrefix(lk, "x-amz-") {
			return errors.New("presign: query already carries credential parameter " + k)
		}
	}

	expires := strconv.FormatInt(time.Now().Add(ttl).Unix(), 10)
	sig := computeSignatureWithHeaders(signingSecret, tokenID, r.Method, r.URL.Path, canonicalQuery(q), expires, presignedHeaderBinding(r))
	q.Set("X-Jay-Token", tokenID)
	q.Set("X-Jay-Expires", expires)
	q.Set("X-Jay-Signature", sig)
	r.URL.RawQuery = q.Encode()
	return nil
}

func validatePresignedRequest(r *http.Request, signingSecret string, au *auth.Auth) (*meta.Token, error) {
	q := r.URL.Query()
	tokenID := q.Get("X-Jay-Token")
	expiresStr := q.Get("X-Jay-Expires")
	signature := q.Get("X-Jay-Signature")

	if tokenID == "" || expiresStr == "" || signature == "" {
		return nil, errors.New("missing presigned URL parameters")
	}

	// Check expiry
	expiresUnix, err := strconv.ParseInt(expiresStr, 10, 64)
	if err != nil {
		return nil, errors.New("invalid expires value")
	}
	nowUnix := time.Now().Unix()
	if nowUnix > expiresUnix {
		return nil, errors.New("presigned URL has expired")
	}
	if expiresUnix-nowUnix > int64(auth.MaxPresignExpiry/time.Second) {
		return nil, errors.New("presigned URL expiry exceeds maximum of 7 days")
	}

	// Verify HMAC — include canonical query (excluding meta params) and any
	// sensitive copy/operation headers in signature
	cq := canonicalQuery(q)
	expected := computeSignatureWithHeaders(signingSecret, tokenID, r.Method, r.URL.Path, cq, expiresStr, presignedHeaderBinding(r))
	if !hmac.Equal([]byte(signature), []byte(expected)) {
		return nil, errors.New("invalid signature")
	}

	// Load token from auth cache / db
	token, err := au.GetTokenCached(tokenID)
	if err != nil {
		if errors.Is(err, auth.ErrTokenRevoked) {
			return nil, errors.New("token is not active")
		}
		if errors.Is(err, auth.ErrTokenExpired) {
			return nil, errors.New("token has expired")
		}
		return nil, errors.New("token not found")
	}
	if token.Status != "active" {
		return nil, errors.New("token is not active")
	}

	// Check token expiry
	if token.ExpiresAt != nil && time.Now().After(*token.ExpiresAt) {
		return nil, errors.New("token has expired")
	}

	// Check account status via auth cache / db
	if err := au.CheckAccountActive(token.AccountID); err != nil {
		if errors.Is(err, auth.ErrAccessDenied) {
			return nil, errors.New("account is not active")
		}
		return nil, errors.New("account not found")
	}

	return token, nil
}
