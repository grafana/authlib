package authn

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/grafana/authlib/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenCacheExpiration(t *testing.T) {
	for _, tt := range []struct {
		name      string
		elapsed   time.Duration
		wantCache bool
	}{
		{name: "normal lifetime", wantCache: true},
		{name: "just above margin", elapsed: 15*time.Second - time.Nanosecond, wantCache: true},
		{name: "at margin", elapsed: 15 * time.Second},
		{name: "just below margin", elapsed: 15*time.Second + time.Nanosecond},
		{name: "short remaining lifetime", elapsed: 20 * time.Second},
		{name: "expired", elapsed: 31 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Keep the default cache expiration semantics without a background janitor.
				tc := &tokenCache{cache: cache.NewLocalCache(cache.Config{})}
				token := signAccessToken(t, 30*time.Second)
				time.Sleep(tt.elapsed)

				ctx := context.Background()
				require.NoError(t, tc.set(ctx, "token", token))
				got, ok := tc.get(ctx, "token")
				assert.Equal(t, tt.wantCache, ok)
				if tt.wantCache {
					assert.Equal(t, token, got)
					// Advance past the cache deadline, while the JWT is still valid.
					time.Sleep(15*time.Second - tt.elapsed + time.Nanosecond)
					_, ok = tc.get(ctx, "token")
					assert.False(t, ok)
				}
			})
		})
	}
}

func noBody() ([]byte, error) { return nil, nil }

func TestTokenCacheSharedFetch(t *testing.T) {
	t.Run("a caller that gives up doesn't fail the others", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := &tokenCache{cache: cache.NewLocalCache(cache.Config{})}
			token := signAccessToken(t, time.Hour)
			release := make(chan struct{})
			fetches := 0
			fetch := func(ctx context.Context, _ []byte) (string, error) {
				fetches++
				select {
				case <-release:
					return token, ctx.Err()
				case <-ctx.Done():
					return "", ctx.Err()
				}
			}

			first, cancelFirst := context.WithCancel(context.Background())
			firstErr := make(chan error, 1)
			go func() {
				_, _, err := tc.getOrFetch(first, "key", noBody, fetch)
				firstErr <- err
			}()
			synctest.Wait() // The first caller's fetch is in flight.

			type result struct {
				token string
				err   error
			}
			second := make(chan result, 1)
			go func() {
				token, _, err := tc.getOrFetch(context.Background(), "key", noBody, fetch)
				second <- result{token, err}
			}()
			synctest.Wait() // The second caller waits on the same fetch.

			cancelFirst()
			require.ErrorIs(t, <-firstErr, context.Canceled, "the first caller returns as soon as it gives up")

			close(release)
			got := <-second
			require.NoError(t, got.err, "the shared fetch was not canceled with the first caller")
			assert.Equal(t, token, got.token)
			assert.Equal(t, 1, fetches)

			cached, hit, err := tc.getOrFetch(context.Background(), "key", noBody, fetch)
			require.NoError(t, err)
			assert.True(t, hit, "the shared fetch's token was cached")
			assert.Equal(t, token, cached)
		})
	})

	t.Run("the fetch keeps the caller's values", func(t *testing.T) {
		type key struct{}
		tc := &tokenCache{cache: cache.NewLocalCache(cache.Config{})}
		ctx := context.WithValue(context.Background(), key{}, "trace")
		_, _, err := tc.getOrFetch(ctx, "key", noBody, func(ctx context.Context, _ []byte) (string, error) {
			assert.Equal(t, "trace", ctx.Value(key{}))
			return "token", nil
		})
		require.NoError(t, err)
	})

	t.Run("a fetch that hangs is bounded", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := &tokenCache{cache: cache.NewLocalCache(cache.Config{})}
			start := time.Now()
			_, _, err := tc.getOrFetch(context.Background(), "key", noBody, func(ctx context.Context, _ []byte) (string, error) {
				<-ctx.Done()
				return "", ctx.Err()
			})
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, fetchTimeout, time.Since(start))
		})
	})
}

func TestSubjectKeyMemo(t *testing.T) {
	var memo subjectKeyMemo
	tokens := []string{
		signSubjectToken(t, time.Hour, "user:1", nil),
		signSubjectToken(t, time.Hour, "user:2", &ActorClaims{Subject: "access-policy:plugin"}),
		"not-a-jwt",
		"",
	}
	for range 2 { // Computed, then memoized.
		for _, token := range tokens {
			assert.Equal(t, subjectTokenCacheKey(token), memo.get(token))
		}
	}

	// The memo is bounded.
	for i := range maxSubjectKeys + 1 {
		memo.get(fmt.Sprintf("token-%d", i))
	}
	assert.LessOrEqual(t, len(memo.keys), maxSubjectKeys)
	assert.Equal(t, subjectTokenCacheKey(tokens[0]), memo.get(tokens[0]))
}
