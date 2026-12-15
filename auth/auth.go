// Package auth validates jay's credentials: bearer tokens and real SigV4
// signatures, plus per-action, per-bucket and per-prefix scoping.
//
// SigV4 verification recomputes the body hash rather than trusting the one the
// client declared, so an altered body does not pass. That is why signed requests
// carrying a payload hash are size-capped: the body has to be buffered to be
// hashed. The streaming modes (aws-chunked, see chunked.go) are the uncapped
// alternative: each chunk is verified as it streams, and the body only ends
// once the whole signature chain has.
package auth

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ivangsm/jay/internal/jsonx"
	"github.com/ivangsm/jay/meta"
	"golang.org/x/crypto/bcrypt"
)

// Sentinel errors for authentication.
//
// They are deliberately NOT distinguished in the HTTP response: telling a caller
// whether a token exists, is expired or was revoked is itself an oracle.
var (
	ErrNoCredentials      = errors.New("no credentials provided")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrTokenExpired       = errors.New("token expired")
	ErrTokenRevoked       = errors.New("token revoked")
	ErrAccessDenied       = errors.New("access denied")
)

const authCacheTTL = 5 * time.Minute

// accountCacheTTL bounds how long an active/suspended account status is cached
// in memory. Account mutations (CreateAccount) also trigger immediate eviction
// via meta.DB.SetAccountInvalidateHook.
const accountCacheTTL = 10 * time.Second

// bucketPublicCacheTTL bounds how long IsPublicRead caches a bucket's
// public-read status for unauthenticated requests.
const bucketPublicCacheTTL = 5 * time.Second

// policyCacheMax caps the compiled BucketPolicy cache so arbitrary policies
// cannot grow memory without bound.
const policyCacheMax = 1024

// authFailCacheTTL is how long a failed bcrypt comparison is remembered.
//
// bcrypt costs ~60-100ms of CPU per attempt, so replaying the same bad
// credentials is a cheap way to burn the whole CPU budget. Caching the
// *failure* for a few seconds makes identical retries free. The TTL is kept
// deliberately short so a secret rotation (or a token being re-created with a
// new secret) is never blocked for more than a few seconds.
const authFailCacheTTL = 5 * time.Second

// authFailCacheMax caps the negative cache so an attacker cycling through
// random secrets cannot grow it without bound. When exceeded, expired entries
// are swept and — if that is not enough — the map is dropped entirely.
const authFailCacheMax = 4096

// authCacheMax, accountCacheMax, and publicBucketCacheMax bound the remaining
// in-memory auth caches against unbounded growth under high cardinality inputs.
const (
	authCacheMax         = 16384
	accountCacheMax      = 4096
	publicBucketCacheMax = 4096
)

// authCacheEntry stores a validated token with an expiry time.
type authCacheEntry struct {
	token     *meta.Token
	expiresAt time.Time
}

// authFailEntry remembers a rejected credential pair until deadline.
type authFailEntry struct {
	tokenID  string
	err      error
	deadline time.Time
}

type accountCacheEntry struct {
	err       error
	expiresAt time.Time
}

type publicBucketEntry struct {
	public    bool
	expiresAt time.Time
}

var (
	policyCacheMu sync.RWMutex
	policyCache   = make(map[[32]byte]*BucketPolicy)
)

// Auth handles authentication and authorization.
type Auth struct {
	db                *meta.DB
	mu                sync.RWMutex
	cache             map[[32]byte]authCacheEntry
	sigV4Cache        map[string]authCacheEntry
	failCache         map[[32]byte]authFailEntry
	tokenKeys         map[string]map[[32]byte]struct{} // tokenID → set of cache keys (positive + negative)
	accountCache      map[string]accountCacheEntry
	publicBucketCache map[string]publicBucketEntry
	tokenGen          atomic.Uint64
	accountGen        atomic.Uint64
	bucketGen         atomic.Uint64
}

// New creates an Auth instance.
func New(db *meta.DB) *Auth {
	a := &Auth{
		db:                db,
		cache:             make(map[[32]byte]authCacheEntry),
		sigV4Cache:        make(map[string]authCacheEntry),
		failCache:         make(map[[32]byte]authFailEntry),
		tokenKeys:         make(map[string]map[[32]byte]struct{}),
		accountCache:      make(map[string]accountCacheEntry),
		publicBucketCache: make(map[string]publicBucketEntry),
	}
	if db != nil {
		db.SetAccountInvalidateHook(a.InvalidateAccount)
		db.SetBucketInvalidateHook(a.InvalidateBucket)
	}
	return a
}

// cacheKey produces a SHA-256 hash of tokenID:secret for cache lookup.
func cacheKey(tokenID, secret string) [32]byte {
	return sha256.Sum256([]byte(tokenID + ":" + secret))
}

// InvalidateToken removes all cache entries (positive and negative) for a
// given token ID. Call this when a token is revoked or modified.
func (a *Auth) InvalidateToken(tokenID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tokenGen.Add(1)
	delete(a.sigV4Cache, tokenID)
	if keys, ok := a.tokenKeys[tokenID]; ok {
		for k := range keys {
			delete(a.cache, k)
			delete(a.failCache, k)
		}
		delete(a.tokenKeys, tokenID)
	}
}

// InvalidateAccount removes cached account status for accountID so account
// suspension or reactivation takes effect immediately.
func (a *Auth) InvalidateAccount(accountID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.accountGen.Add(1)
	a.tokenGen.Add(1)
	delete(a.accountCache, accountID)
	for tid, entry := range a.sigV4Cache {
		if entry.token != nil && entry.token.AccountID == accountID {
			delete(a.sigV4Cache, tid)
		}
	}
	for k, entry := range a.cache {
		if entry.token != nil && entry.token.AccountID == accountID {
			delete(a.cache, k)
			if entry.token.TokenID != "" {
				a.forgetKey(entry.token.TokenID, k)
			}
		}
	}
}

// InvalidateBucket removes cached public-read status for bucketName so
// visibility changes or bucket deletion take effect immediately.
func (a *Auth) InvalidateBucket(bucketName string) {
	a.mu.Lock()
	a.bucketGen.Add(1)
	delete(a.publicBucketCache, bucketName)
	a.mu.Unlock()
}

// rememberKey associates a cache key with its token ID so InvalidateToken can
// evict it later. Caller must hold a.mu.
func (a *Auth) rememberKey(tokenID string, key [32]byte) {
	if a.tokenKeys[tokenID] == nil {
		a.tokenKeys[tokenID] = make(map[[32]byte]struct{})
	}
	a.tokenKeys[tokenID][key] = struct{}{}
}

// forgetKey disassociates a cache key from tokenID and deletes the inner map
// once empty so tokenKeys never leaks entries after cache eviction.
// Caller must hold a.mu.
func (a *Auth) forgetKey(tokenID string, key [32]byte) {
	keys := a.tokenKeys[tokenID]
	if keys == nil {
		return
	}
	delete(keys, key)
	if len(keys) == 0 {
		delete(a.tokenKeys, tokenID)
	}
}

// cacheAuthFailure records a rejected credential pair so identical retries do
// not pay for bcrypt again within authFailCacheTTL.
func (a *Auth) cacheAuthFailure(tokenID string, key [32]byte, failErr error, now time.Time, gen uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tokenGen.Load() != gen {
		return
	}

	if len(a.failCache) >= authFailCacheMax {
		for k, e := range a.failCache {
			if now.After(e.deadline) {
				delete(a.failCache, k)
				a.forgetKey(e.tokenID, k)
			}
		}
		// Still full of live entries: drop everything rather than grow without
		// bound. Worst case a handful of attackers pay for bcrypt again.
		if len(a.failCache) >= authFailCacheMax {
			for k, e := range a.failCache {
				a.forgetKey(e.tokenID, k)
			}
			a.failCache = make(map[[32]byte]authFailEntry)
		}
	}

	a.failCache[key] = authFailEntry{tokenID: tokenID, err: failErr, deadline: now.Add(authFailCacheTTL)}
	a.rememberKey(tokenID, key)
}

// Authenticate extracts and validates credentials from the request.
// Supports: Authorization: Bearer <token_id>:<secret>
func (a *Auth) Authenticate(r *http.Request) (*meta.Token, error) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return nil, ErrNoCredentials
	}

	// Bearer <token_id>:<secret>
	if after, ok := strings.CutPrefix(authHeader, "Bearer "); ok {
		// A bearer token has no signature to seed a chunk chain with, so an
		// aws-chunked body under one can be neither verified nor decoded. The
		// HTTP layer refuses it before authentication (api.withChunkedBodyGate);
		// this is the second gate, so that reordering the middleware can never
		// make a bearer request store its framing as the object. Checked before
		// bcrypt: there is nothing to authenticate a request for that cannot run.
		if hdr := ChunkedBodyIndicator(r); hdr != "" {
			return nil, fmt.Errorf("%w: announced by %s; only a SigV4 Authorization header can carry an aws-chunked body",
				ErrChunkedBodyUnsupported, hdr)
		}
		parts := strings.SplitN(after, ":", 2)
		if len(parts) != 2 {
			return nil, ErrInvalidCredentials
		}
		tokenID, secret := parts[0], parts[1]
		return a.validateToken(tokenID, secret)
	}

	// AWS Signature V4
	if strings.HasPrefix(authHeader, "AWS4-HMAC-SHA256 ") {
		return a.AuthenticateSigV4(r)
	}

	return nil, ErrInvalidCredentials
}

// AuthenticateCredentials validates a token_id and secret pair directly,
// without requiring an HTTP request. Used by the native protocol.
func (a *Auth) AuthenticateCredentials(tokenID, secret string) (*meta.Token, error) {
	return a.validateToken(tokenID, secret)
}

func (a *Auth) validateToken(tokenID, secret string) (*meta.Token, error) {
	// Fast path: check cache with a read lock.
	key := cacheKey(tokenID, secret)
	now := time.Now()

	a.mu.RLock()
	entry, hit := a.cache[key]
	hit = hit && now.Before(entry.expiresAt)
	failEntry, failHit := a.failCache[key]
	failHit = failHit && now.Before(failEntry.deadline)
	gen := a.tokenGen.Load()
	a.mu.RUnlock()

	// Negative cache: identical bad credentials are rejected without bcrypt.
	if failHit {
		return nil, failEntry.err
	}

	if hit {
		// Re-check revocation/expiry on the cached token without bcrypt.
		if entry.token.Status == "revoked" {
			return nil, ErrTokenRevoked
		}
		if entry.token.ExpiresAt != nil && now.After(*entry.token.ExpiresAt) {
			return nil, ErrTokenExpired
		}
		// Account status must be re-checked on every request: suspending an
		// account has to take effect immediately, not after authCacheTTL. This
		// is an O(1) bbolt View, orders of magnitude cheaper than bcrypt.
		if err := a.CheckAccountActive(entry.token.AccountID); err != nil {
			return nil, err
		}
		return entry.token, nil
	}

	// Slow path: full validation with bcrypt.
	token, err := a.db.GetToken(tokenID)
	if err != nil {
		if errors.Is(err, meta.ErrTokenNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	if token.Status == "revoked" {
		return nil, ErrTokenRevoked
	}

	if token.ExpiresAt != nil && now.After(*token.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	if err := bcrypt.CompareHashAndPassword([]byte(token.SecretHash), []byte(secret)); err != nil {
		// Remember the failure briefly so a replay of the same wrong secret
		// does not cost another bcrypt round.
		a.cacheAuthFailure(tokenID, key, ErrInvalidCredentials, now, gen)
		return nil, ErrInvalidCredentials
	}

	// Verify account exists and is active
	if err := a.CheckAccountActive(token.AccountID); err != nil {
		return nil, err
	}

	// Store in cache — clone the token and strip SecretKey so the cache
	// never holds the plaintext secret (Bearer auth only needs bcrypt).
	cached := *token
	cached.SecretKey = ""
	a.mu.Lock()
	if a.tokenGen.Load() == gen {
		if len(a.cache) >= authCacheMax {
			for k, e := range a.cache {
				if now.After(e.expiresAt) {
					delete(a.cache, k)
					if e.token != nil && e.token.TokenID != "" {
						a.forgetKey(e.token.TokenID, k)
					}
				}
			}
			if len(a.cache) >= authCacheMax {
				for k, e := range a.cache {
					if e.token != nil && e.token.TokenID != "" {
						a.forgetKey(e.token.TokenID, k)
					}
				}
				a.cache = make(map[[32]byte]authCacheEntry)
			}
		}
		a.cache[key] = authCacheEntry{token: &cached, expiresAt: now.Add(authCacheTTL)}
		a.rememberKey(token.TokenID, key)
	}
	a.mu.Unlock()

	return token, nil
}

// GetTokenCached retrieves a token by ID using a short-TTL in-memory cache
// (evicted immediately via InvalidateToken). Unlike validateToken's Bearer
// cache, this preserves SecretKey for SigV4 HMAC verification.
func (a *Auth) GetTokenCached(tokenID string) (*meta.Token, error) {
	now := time.Now()
	a.mu.RLock()
	entry, hit := a.sigV4Cache[tokenID]
	hit = hit && now.Before(entry.expiresAt)
	gen := a.tokenGen.Load()
	a.mu.RUnlock()

	if hit {
		if entry.token.Status == "revoked" {
			return nil, ErrTokenRevoked
		}
		if entry.token.ExpiresAt != nil && now.After(*entry.token.ExpiresAt) {
			return nil, ErrTokenExpired
		}
		return entry.token, nil
	}

	token, err := a.db.GetToken(tokenID)
	if err != nil {
		return nil, err
	}
	if token.Status == "revoked" {
		return nil, ErrTokenRevoked
	}
	if token.ExpiresAt != nil && now.After(*token.ExpiresAt) {
		return nil, ErrTokenExpired
	}
	cached := *token
	a.mu.Lock()
	if a.tokenGen.Load() == gen {
		if len(a.sigV4Cache) >= authCacheMax {
			for tid, e := range a.sigV4Cache {
				if now.After(e.expiresAt) {
					delete(a.sigV4Cache, tid)
				}
			}
			if len(a.sigV4Cache) >= authCacheMax {
				a.sigV4Cache = make(map[string]authCacheEntry)
			}
		}
		a.sigV4Cache[tokenID] = authCacheEntry{token: &cached, expiresAt: now.Add(authCacheTTL)}
	}
	a.mu.Unlock()
	return token, nil
}

// CheckAccountActive verifies the owning account still exists and is active,
// using a short-TTL in-memory cache backed by SetAccountInvalidateHook.
// Returns ErrInvalidCredentials when the account is gone and ErrAccessDenied
// when it is suspended.
func (a *Auth) CheckAccountActive(accountID string) error {
	now := time.Now()
	a.mu.RLock()
	entry, hit := a.accountCache[accountID]
	hit = hit && now.Before(entry.expiresAt)
	gen := a.accountGen.Load()
	a.mu.RUnlock()
	if hit {
		return entry.err
	}

	var resErr error
	account, err := a.db.GetAccount(accountID)
	if err != nil {
		resErr = ErrInvalidCredentials
	} else if account.Status != "active" {
		resErr = ErrAccessDenied
	}

	a.mu.Lock()
	if a.accountGen.Load() == gen {
		if _, exists := a.accountCache[accountID]; !exists && len(a.accountCache) >= accountCacheMax {
			for id, e := range a.accountCache {
				if now.After(e.expiresAt) {
					delete(a.accountCache, id)
				}
			}
			if len(a.accountCache) >= accountCacheMax {
				a.accountCache = make(map[string]accountCacheEntry)
			}
		}
		a.accountCache[accountID] = accountCacheEntry{err: resErr, expiresAt: now.Add(accountCacheTTL)}
	}
	a.mu.Unlock()
	return resErr
}

// Authorize checks if the token has permission for the given action on the bucket/key.
func (a *Auth) Authorize(token *meta.Token, action, bucketName, objectKey string) error {
	// Check action is allowed
	if !containsAction(token.AllowedActions, action) {
		return ErrAccessDenied
	}

	// Check bucket scope (empty means all buckets)
	if len(token.BucketScope) > 0 && !contains(token.BucketScope, bucketName) {
		return ErrAccessDenied
	}

	// Check prefix scope (empty means all prefixes)
	if len(token.PrefixScope) > 0 && objectKey != "" {
		if !hasMatchingPrefix(token.PrefixScope, objectKey) {
			return ErrAccessDenied
		}
	}

	return nil
}

// AuthorizeBucketOwnership checks that the token is entitled to operate on an
// EXISTING bucket's metadata (delete, head, and any other cross-account
// sensitive bucket operation). It runs in addition to Authorize, which only
// says what the token is scoped to: "bucket:write-meta" with no BucketScope
// passes Authorize for every bucket name, other accounts' included.
//
// Access is granted when the token's account owns the bucket, when the bucket
// has no recorded owner, or when the token's BucketScope names the bucket
// explicitly (how an operator delegates cross-account access).
func (a *Auth) AuthorizeBucketOwnership(token *meta.Token, bucket *meta.Bucket) error {
	return authorizeBucketOwnership(token, bucket)
}

// authorizeBucketOwnership is the ownership half of AuthorizeBucketAccess. It
// needs no Auth state, so it is reachable from packages that hold a bucket but
// not an *Auth.
func authorizeBucketOwnership(token *meta.Token, bucket *meta.Bucket) error {
	if token == nil || bucket == nil {
		return ErrAccessDenied
	}
	if bucket.OwnerAccountID == "" {
		return nil
	}
	if token.AccountID == bucket.OwnerAccountID {
		return nil
	}
	// Explicit delegation: the operator scoped this token to this bucket.
	if contains(token.BucketScope, bucket.Name) {
		return nil
	}
	return ErrAccessDenied
}

// AuthorizeBucketAccess is the cross-account gate for an EXISTING bucket, and
// the single place where "may this token touch this bucket at all?" is decided.
// Authorize answers a different question — what the token is scoped to — and
// "*" with no BucketScope passes it for every bucket in the store. Every path
// that has resolved a bucket calls this, so a new handler inherits the check.
//
// Access is granted when, in this order:
//
//  1. the token's account owns the bucket, the bucket has no recorded owner,
//     or the token's BucketScope names it — see AuthorizeBucketOwnership;
//  2. the bucket is public-read and the action is a read of object data (the
//     same rule that lets an anonymous caller read it);
//  3. a bucket policy carries an explicit allow that matches the subject, the
//     action, the prefix and the IP conditions.
//
// Otherwise denied: a bucket with no policy, or a policy that cannot be
// parsed, has nothing to grant. Deny statements are evaluated afterwards by
// the caller and always win.
//
// A package-level function, not a method: the decision needs no database, which
// is what lets objops and both transports share it.
func AuthorizeBucketAccess(token *meta.Token, bucket *meta.Bucket, action, objectKey, sourceIP string) error {
	if bucket == nil {
		return ErrAccessDenied
	}
	if authorizeBucketOwnership(token, bucket) == nil {
		return nil
	}
	if bucket.Visibility == meta.VisibilityPublicRead &&
		(action == meta.ActionObjectGet || action == meta.ActionObjectList) {
		return nil
	}

	policy, err := ParsePolicy(bucket.PolicyJSON)
	if err != nil || policy == nil {
		return ErrAccessDenied
	}
	tokenID := ""
	if token != nil {
		tokenID = token.TokenID
	}
	if EvaluatePolicyAllow(policy, tokenID, action, objectKey, sourceIP) {
		return nil
	}
	return ErrAccessDenied
}

// ParsePolicy decodes a bucket policy and compiles its conditions. A bucket
// with no policy returns (nil, nil) — the caller decides what that means, and
// for AuthorizeBucketAccess it means deny.
//
// Decoded with jsonx.Lenient, not json/v2's defaults: policies are written by
// hand, and under case-sensitive matching an AWS-style document
// ("Effect"/"Statements") would parse with its Deny statement silently gone.
//
// This is the only unmarshalling of a bucket policy in the tree: two of them
// would be two dialects.
func ParsePolicy(policyJSON jsontext.Value) (*BucketPolicy, error) {
	if len(policyJSON) == 0 {
		return nil, nil
	}
	key := sha256.Sum256(policyJSON)
	policyCacheMu.RLock()
	if cached, ok := policyCache[key]; ok {
		policyCacheMu.RUnlock()
		return cached, nil
	}
	policyCacheMu.RUnlock()

	var policy BucketPolicy
	if err := jsonv2.Unmarshal(policyJSON, &policy, jsonx.Lenient); err != nil {
		return nil, err
	}
	policy.Compile()

	policyCacheMu.Lock()
	if len(policyCache) >= policyCacheMax {
		policyCache = make(map[[32]byte]*BucketPolicy)
	}
	policyCache[key] = &policy
	policyCacheMu.Unlock()
	return &policy, nil
}

// IsPublicRead checks if a bucket is publicly readable.
func (a *Auth) IsPublicRead(bucketName string) bool {
	now := time.Now()
	a.mu.RLock()
	entry, hit := a.publicBucketCache[bucketName]
	hit = hit && now.Before(entry.expiresAt)
	gen := a.bucketGen.Load()
	a.mu.RUnlock()
	if hit {
		return entry.public
	}

	b, err := a.db.GetBucket(bucketName)
	pub := err == nil && b.Visibility == meta.VisibilityPublicRead

	a.mu.Lock()
	if a.bucketGen.Load() == gen {
		if _, exists := a.publicBucketCache[bucketName]; !exists && len(a.publicBucketCache) >= publicBucketCacheMax {
			for name, e := range a.publicBucketCache {
				if now.After(e.expiresAt) {
					delete(a.publicBucketCache, name)
				}
			}
			if len(a.publicBucketCache) >= publicBucketCacheMax {
				a.publicBucketCache = make(map[string]publicBucketEntry)
			}
		}
		a.publicBucketCache[bucketName] = publicBucketEntry{public: pub, expiresAt: now.Add(bucketPublicCacheTTL)}
	}
	a.mu.Unlock()
	return pub
}

// HashSecret hashes a secret for storage using bcrypt.
func HashSecret(secret string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func containsAction(actions []string, action string) bool {
	for _, a := range actions {
		if a == action || a == "*" {
			return true
		}
	}
	return false
}

func contains(slice []string, item string) bool {
	return slices.Contains(slice, item)
}

// AuthorizeWithPolicy performs all existing Authorize checks and additionally
// evaluates a bucket policy (if provided) against the request context.
// Deny in the policy always takes precedence.
func (a *Auth) AuthorizeWithPolicy(token *meta.Token, action, bucketName, objectKey, clientIP string, policyJSON jsontext.Value) error {
	// Run existing token-level authorization first.
	if err := a.Authorize(token, action, bucketName, objectKey); err != nil {
		return err
	}

	// If no policy is attached, token authorization alone is sufficient.
	if len(policyJSON) == 0 {
		return nil
	}

	policy, err := ParsePolicy(policyJSON)
	if err != nil {
		// Malformed policy should not silently grant access.
		return ErrAccessDenied
	}

	if EvaluatePolicyDeny(policy, token.TokenID, action, objectKey, clientIP) {
		return ErrAccessDenied
	}

	return nil
}

func hasMatchingPrefix(prefixes []string, key string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}
