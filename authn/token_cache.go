package authn

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/sync/singleflight"

	"github.com/grafana/authlib/cache"
)

// tokenCache caches short-lived bearer tokens minted by auth-api, keyed by an opaque cache key
// the caller derives from its own request shape. Concurrent calls for the same key are coalesced
// via singleflight, and cache TTL is taken from each minted token's own JWT expiry. Shared by
// every auth-api token client in this package so the cache/coalescing logic is written once
// instead of once per capability (exchange, derive, ...).
type tokenCache struct {
	cache   cache.Cache
	singlef singleflight.Group

	// subjectKeys memoizes subjectTokenCacheKey, which parses a JWT, so a cache hit doesn't
	// parse the subject token again on every call.
	subjectKeys subjectKeyMemo
}

// fetchTimeout bounds a shared fetch, which no single caller's context cancels.
const fetchTimeout = 30 * time.Second

// getOrFetch returns the cached token for key, or calls fetch with the request body to mint one
// and caches it (best effort) under key before returning. hit reports whether the value came
// from cache, for callers that want to record it on their span.
//
// Concurrent calls for key share one fetch. It keeps ctx's values, such as the trace, but not
// its cancellation: one caller giving up must not fail the others waiting on the same fetch.
// Each caller still returns as soon as its own ctx is done.
//
// The fetch can therefore outlive this call, after which the caller may modify whatever its
// request points to. So body, which reads the request, only runs before getOrFetch returns, and
// fetch must not read the request. body is not called on a cache hit.
func (t *tokenCache) getOrFetch(ctx context.Context, key string, body func() ([]byte, error), fetch func(ctx context.Context, body []byte) (string, error)) (token string, hit bool, err error) {
	if token, ok := t.get(ctx, key); ok {
		return token, true, nil
	}

	data, err := body()
	if err != nil {
		return "", false, err
	}

	results := t.singlef.DoChan(key, func() (any, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		defer cancel()
		token, err := fetch(fetchCtx, data)
		if err != nil {
			return nil, err
		}
		// A valid token was already minted, so a caching failure shouldn't fail the call.
		_ = t.set(fetchCtx, key, token)
		return token, nil
	})
	select {
	case <-ctx.Done():
		return "", false, ctx.Err()
	case result := <-results:
		if result.Err != nil {
			return "", false, result.Err
		}
		return result.Val.(string), false, nil
	}
}

// subjectTokenCacheKey returns the cache key part for subjectToken, memoized.
func (t *tokenCache) subjectTokenCacheKey(subjectToken string) string {
	return t.subjectKeys.get(subjectToken)
}

// maxSubjectKeys bounds subjectKeyMemo. Past it, the memo starts over: a miss only costs a parse.
const maxSubjectKeys = 1024

// subjectKeyMemo memoizes subjectTokenCacheKey by the exact subject token. The key is a pure
// function of the token, so a memoized key is always the one a parse would return. It is kept
// in process memory only, never in the token cache, which may be shared or remote.
type subjectKeyMemo struct {
	mu   sync.RWMutex
	keys map[string]string
}

func (m *subjectKeyMemo) get(subjectToken string) string {
	if subjectToken == "" {
		return ""
	}
	m.mu.RLock()
	key, ok := m.keys[subjectToken]
	m.mu.RUnlock()
	if ok {
		return key
	}

	key = subjectTokenCacheKey(subjectToken)
	m.mu.Lock()
	if m.keys == nil || len(m.keys) >= maxSubjectKeys {
		m.keys = make(map[string]string)
	}
	m.keys[subjectToken] = key
	m.mu.Unlock()
	return key
}

func (t *tokenCache) get(ctx context.Context, key string) (string, bool) {
	if token, err := t.cache.Get(ctx, key); err == nil {
		return string(token), true
	}
	return "", false
}

func (t *tokenCache) set(ctx context.Context, key, token string) error {
	const cacheLeeway = 15 * time.Second

	parsed, err := jwt.ParseSigned(token, tokenSignAlgs)
	if err != nil {
		return fmt.Errorf("failed to parse token: %w", err)
	}

	var claims jwt.Claims
	if err = parsed.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return fmt.Errorf("failed to extract claims from the token: %w", err)
	}

	remaining := time.Until(claims.Expiry.Time())
	if remaining <= cacheLeeway {
		// Non-positive cache durations can mean no expiration.
		return nil
	}

	return t.cache.Set(ctx, key, []byte(token), remaining-cacheLeeway)
}
