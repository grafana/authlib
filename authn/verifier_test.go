package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var firstKeyID = "key-1"
var firstKey = decodePrivateKey([]byte(`
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEID6lXWsmcv/UWn9SptjOThsy88cifgGIBj2Lu0M9I8tQoAoGCCqGSM49
AwEHoUQDQgAEsf6eNnNMNhl+q7jXsbdUf3ADPh248uoFUSSV9oBzgptyokHCjJz6
n6PKDm2W7i3S2+dAs5M5f3s7d8KiLjGZdQ==
-----END EC PRIVATE KEY-----
`))

var secondKeyId = "key-2"
var secondKey = decodePrivateKey([]byte(`
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIAu+avTG/oVGwVv1f52UBJ9afHZLnbfCxKowdDidrRPToAoGCCqGSM49
AwEHoUQDQgAEyg76i36+fP79FOQhsIhvAE4St9GJBjDm1119oaOtSzhQyx/tYZIi
ogn7UkIO0mXbES116mFI+YbC6wUpic3M2w==
-----END EC PRIVATE KEY-----
`))

func decodePrivateKey(data []byte) *ecdsa.PrivateKey {
	block, _ := pem.Decode(data)
	if block == nil {
		panic("should include PEM block")
	}

	privateKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		panic(fmt.Sprintf("should be able to parse ec private key: %v", err))

	}
	if privateKey.Curve.Params().Name != "P-256" {
		panic("should be valid private key")
	}

	return privateKey
}

func TestVerifier_Verify(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		response, err := json.Marshal(jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{
				{Key: firstKey.Public(), KeyID: firstKeyID, Algorithm: string(jose.ES256)},
			},
		})
		require.NoError(t, err)
		_, _ = w.Write([]byte(response))
	}))

	type CustomClaims struct{}

	verifier := NewVerifier[CustomClaims](
		VerifierConfig{},
		TokenTypeID,
		NewKeyRetriever(KeyRetrieverConfig{SigningKeysURL: server.URL}),
	)

	t.Run("invalid: wrong token format", func(t *testing.T) {
		claims, err := verifier.Verify(context.Background(), "not a jwt token")
		assert.ErrorIs(t, err, ErrParseToken)
		assert.Nil(t, claims)
	})

	t.Run("invalid: unknown signing key", func(t *testing.T) {
		claims, err := verifier.Verify(context.Background(), signSecond(t))
		assert.ErrorIs(t, err, ErrInvalidSigningKey)
		assert.Nil(t, claims)
	})

	t.Run("invalid: transient http error", func(t *testing.T) {
		verifier := NewVerifier[CustomClaims](
			VerifierConfig{},
			TokenTypeID,
			NewKeyRetriever(KeyRetrieverConfig{SigningKeysURL: "http://localhost:8000/v1/unknown"}),
		)
		claims, err := verifier.Verify(context.Background(), signFirst(t))
		assert.ErrorIs(t, err, ErrFetchingSigningKey)
		assert.Nil(t, claims)
	})

	t.Run("invalid: unexpected status code", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))

		verifier := NewVerifier[CustomClaims](
			VerifierConfig{},
			TokenTypeID,
			NewKeyRetriever(KeyRetrieverConfig{SigningKeysURL: server.URL}),
		)
		claims, err := verifier.Verify(context.Background(), signFirst(t))
		assert.ErrorIs(t, err, ErrFetchingSigningKey)
		assert.Nil(t, claims)
	})

	t.Run("invalid: correct key id but wrong key", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			response, err := json.Marshal(jose.JSONWebKeySet{
				Keys: []jose.JSONWebKey{
					{Key: secondKey.Public(), KeyID: firstKeyID, Algorithm: string(jose.ES256)},
				},
			})
			require.NoError(t, err)
			_, _ = w.Write([]byte(response))
		}))

		verifier := NewVerifier[CustomClaims](
			VerifierConfig{},
			TokenTypeID,
			NewKeyRetriever(KeyRetrieverConfig{SigningKeysURL: server.URL}),
		)
		claims, err := verifier.Verify(context.Background(), signSecond(t))
		assert.ErrorIs(t, err, ErrInvalidSigningKey)
		assert.Nil(t, claims)
	})

	t.Run("invalid: token audience not allowed", func(t *testing.T) {
		verifier := NewVerifier[CustomClaims](
			VerifierConfig{AllowedAudiences: []string{"stack:2"}},
			TokenTypeID,
			NewKeyRetriever(KeyRetrieverConfig{SigningKeysURL: server.URL}),
		)
		claims, err := verifier.Verify(context.Background(), signFirst(t))
		assert.ErrorIs(t, err, ErrInvalidAudience)
		assert.Nil(t, claims)
	})

	t.Run("invalid: token expired", func(t *testing.T) {
		verifier := NewVerifier[CustomClaims](
			VerifierConfig{},
			TokenTypeID,
			NewKeyRetriever(KeyRetrieverConfig{SigningKeysURL: server.URL}),
		)
		claims, err := verifier.Verify(context.Background(), signExpired(t))
		assert.ErrorIs(t, err, ErrExpiredToken)
		assert.Nil(t, claims)
	})

	t.Run("invalid: wrong token typ", func(t *testing.T) {
		verifier := NewVerifier[CustomClaims](
			VerifierConfig{},
			TokenTypeAccess,
			NewKeyRetriever(KeyRetrieverConfig{SigningKeysURL: server.URL}),
		)
		claims, err := verifier.Verify(context.Background(), signFirst(t))
		assert.ErrorIs(t, err, ErrInvalidTokenType)
		assert.Nil(t, claims)
	})

	t.Run("valid: token audience allowed", func(t *testing.T) {
		verifier := NewVerifier[CustomClaims](
			VerifierConfig{AllowedAudiences: []string{"stack:1"}},
			TokenTypeID,
			NewKeyRetriever(KeyRetrieverConfig{SigningKeysURL: server.URL}),
		)
		claims, err := verifier.Verify(context.Background(), signFirst(t))
		assert.NoError(t, err)
		assert.NotNil(t, claims)
	})

	t.Run("valid: token", func(t *testing.T) {
		claims, err := verifier.Verify(context.Background(), signFirst(t))
		assert.NoError(t, err)
		assert.NotNil(t, claims)
	})
}

type countingKeyRetriever struct {
	key  *jose.JSONWebKey
	gets int
}

func (k *countingKeyRetriever) Get(context.Context, string) (*jose.JSONWebKey, error) {
	k.gets++
	return k.key, nil
}

func TestVerifier_VerifiedTokenCache(t *testing.T) {
	newVerifier := func(size int) (*VerifierBase[IDTokenClaims], *countingKeyRetriever) {
		keys := &countingKeyRetriever{key: &jose.JSONWebKey{Key: firstKey.Public(), KeyID: firstKeyID, Algorithm: string(jose.ES256)}}
		return NewVerifier[IDTokenClaims](VerifierConfig{AllowedAudiences: []string{"stack:1"}, VerifiedTokenCacheSize: size}, TokenTypeID, keys), keys
	}

	t.Run("hit skips verification and returns a copy", func(t *testing.T) {
		verifier, keys := newVerifier(10)
		token := signFirst(t)

		first, err := verifier.Verify(context.Background(), token)
		require.NoError(t, err)
		first.ID = "changed"

		second, err := verifier.Verify(context.Background(), token)
		require.NoError(t, err)
		assert.Empty(t, second.ID)
		assert.Equal(t, token, second.token)
		assert.Equal(t, 1, keys.gets)
	})

	t.Run("callers cannot modify cached claims", func(t *testing.T) {
		keys := &countingKeyRetriever{key: &jose.JSONWebKey{Key: firstKey.Public(), KeyID: firstKeyID, Algorithm: string(jose.ES256)}}
		cfg := VerifierConfig{VerifiedTokenCacheSize: 10}
		auth := NewDefaultAuthenticator(NewAccessTokenVerifier(cfg, keys), NewIDTokenVerifier(cfg, keys))
		exp := time.Now().Add(time.Hour).Truncate(time.Second)
		provider := fakeTokenProvider{
			at: benchSign(t, TokenTypeAccess, jwt.Claims{Audience: jwt.Audience{"b", "a"}, Expiry: jwt.NewNumericDate(exp)}, AccessTokenClaims{
				Namespace: "stacks-1",
				Scopes:    []string{"b", "a"},
				Actor:     &ActorClaims{Subject: "user:1", IDTokenClaims: IDTokenClaims{Groups: []string{"b", "a"}}},
			}),
			id: benchSign(t, TokenTypeID, jwt.Claims{Expiry: jwt.NewNumericDate(exp)}, IDTokenClaims{
				Namespace: "stacks-1",
				Groups:    []string{"team-b", "team-a"},
			}),
		}

		// The first round inserts into the cache, the later rounds hit it.
		for range 3 {
			info, err := auth.Authenticate(context.Background(), provider)
			require.NoError(t, err)
			require.Equal(t, []string{"team-b", "team-a"}, info.GetGroups())
			require.Equal(t, []string{"b", "a"}, info.GetAudience())
			slices.Sort(info.GetGroups())
			slices.Sort(info.GetAudience())

			at, err := auth.at.Verify(context.Background(), provider.at)
			require.NoError(t, err)
			require.Equal(t, []string{"b", "a"}, at.Rest.Scopes)
			require.Equal(t, []string{"b", "a"}, at.Rest.Actor.Groups)
			require.Equal(t, exp, at.Expiry.Time())
			at.Rest.Scopes[0] = "changed"
			at.Rest.Actor.Groups[0] = "changed"
			at.Rest.Actor.Subject = "changed"
			*at.Expiry = 0
		}
		assert.Equal(t, 2, keys.gets)
	})

	t.Run("evicts the least recently used token", func(t *testing.T) {
		verifier, keys := newVerifier(2)
		a, b, c := signFirst(t), signFirst(t), signFirst(t)
		verify := func(token string, wantGets int) {
			t.Helper()
			_, err := verifier.Verify(context.Background(), token)
			require.NoError(t, err)
			require.Equal(t, wantGets, keys.gets)
		}

		verify(a, 1)
		verify(b, 2)
		verify(a, 2) // hit, a is now more recent than b
		verify(c, 3) // evicts b
		verify(a, 3)
		verify(b, 4)
	})

	t.Run("cached token is rejected and evicted once expired", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			verifier, keys := newVerifier(10)
			token := signToken(t, firstKeyID, firstKey, time.Now().Add(2*time.Minute))

			_, err := verifier.Verify(context.Background(), token)
			require.NoError(t, err)

			// Past expiry plus the default one minute leeway.
			time.Sleep(4 * time.Minute)
			claims, err := verifier.Verify(context.Background(), token)
			assert.ErrorIs(t, err, ErrExpiredToken)
			assert.Nil(t, claims)
			assert.Equal(t, 1, keys.gets)
			assert.Zero(t, verifier.verified.Len())
		})
	})

	t.Run("failed verification is not cached", func(t *testing.T) {
		verifier, keys := newVerifier(10)
		token := signToken(t, firstKeyID, secondKey, time.Now().Add(time.Minute))

		for range 2 {
			_, err := verifier.Verify(context.Background(), token)
			assert.Error(t, err)
		}
		assert.Equal(t, 2, keys.gets)
		assert.Zero(t, verifier.verified.Len())
	})

	t.Run("signed token with a wrong audience is not cached", func(t *testing.T) {
		verifier, keys := newVerifier(10)
		token := benchSign(t, TokenTypeID, jwt.Claims{
			Audience: jwt.Audience{"stack:2"},
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Minute)),
		}, IDTokenClaims{})

		for range 2 {
			_, err := verifier.Verify(context.Background(), token)
			assert.ErrorIs(t, err, ErrInvalidAudience)
		}
		assert.Equal(t, 2, keys.gets)
		assert.Zero(t, verifier.verified.Len())
	})

	t.Run("disabled for claim types without a deep copy", func(t *testing.T) {
		type CustomClaims struct{ Groups []string }
		cfg := VerifierConfig{VerifiedTokenCacheSize: 10}
		assert.Nil(t, NewVerifier[CustomClaims](cfg, TokenTypeID, &countingKeyRetriever{}).verified)
		assert.Nil(t, NewVerifier[*ActorClaims](cfg, TokenTypeID, &countingKeyRetriever{}).verified)
		assert.Nil(t, NewVerifier[ActorClaims](cfg, TokenTypeID, &countingKeyRetriever{}).verified)
	})

	t.Run("disabled with zero size", func(t *testing.T) {
		verifier, keys := newVerifier(0)
		token := signFirst(t)

		for range 2 {
			_, err := verifier.Verify(context.Background(), token)
			require.NoError(t, err)
		}
		assert.Nil(t, verifier.verified)
		assert.Equal(t, 2, keys.gets)
	})
}

// TestVerifier_VerifiedTokenCacheConcurrent has callers modify the claims they get
// while others verify the same tokens. Run with -race to also catch shared memory
// that does not show up as wrong claims.
func TestVerifier_VerifiedTokenCacheConcurrent(t *testing.T) {
	keys := classificationKeyRetriever{key: &jose.JSONWebKey{Key: firstKey.Public(), KeyID: firstKeyID, Algorithm: string(jose.ES256)}}
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	tokens := make([]string, 4)
	for i := range tokens {
		tokens[i] = benchSign(t, TokenTypeAccess, jwt.Claims{Audience: jwt.Audience{"a"}, Expiry: jwt.NewNumericDate(exp)}, AccessTokenClaims{
			Namespace: fmt.Sprintf("stacks-%d", i),
			Scopes:    []string{"s"},
			Actor:     &ActorClaims{Subject: "user:1", IDTokenClaims: IDTokenClaims{Groups: []string{"g"}}},
		})
	}

	// Size 2 is smaller than the number of tokens, so hits, misses and evictions overlap.
	for _, size := range []int{2, 10} {
		t.Run(fmt.Sprintf("size %d", size), func(t *testing.T) {
			verifier := NewAccessTokenVerifier(VerifierConfig{AllowedAudiences: []string{"a"}, VerifiedTokenCacheSize: size}, keys)
			var wg sync.WaitGroup
			for g := range 8 {
				wg.Go(func() {
					for i := range 100 {
						n := (g + i) % len(tokens)
						claims, err := verifier.Verify(context.Background(), tokens[n])
						if !assert.NoError(t, err) {
							return
						}
						ok := assert.Equal(t, fmt.Sprintf("stacks-%d", n), claims.Rest.Namespace) &&
							assert.Equal(t, jwt.Audience{"a"}, claims.Audience) &&
							assert.Equal(t, exp, claims.Expiry.Time()) &&
							assert.Equal(t, []string{"s"}, claims.Rest.Scopes) &&
							assert.Equal(t, "user:1", claims.Rest.Actor.Subject) &&
							assert.Equal(t, []string{"g"}, claims.Rest.Actor.Groups)
						if !ok {
							return
						}
						claims.Audience[0] = "changed"
						*claims.Expiry = 0
						claims.Rest.Scopes[0] = "changed"
						claims.Rest.Actor.Subject = "changed"
						claims.Rest.Actor.Groups[0] = "changed"
					}
				})
			}
			wg.Wait()
		})
	}
}

// TestCloneClaims fills every field, so a field added to the claim types
// without updating clone fails here instead of sharing memory between requests.
func TestCloneClaims(t *testing.T) {
	t.Run("access token", func(t *testing.T) {
		var orig Claims[AccessTokenClaims]
		fillForClone(t, reflect.ValueOf(&orig).Elem(), 3)
		cloned := cloneClaims(orig)
		require.Equal(t, orig, cloned)
		requireNoSharedMemory(t, reflect.ValueOf(orig), reflect.ValueOf(cloned), "claims")
	})
	t.Run("id token", func(t *testing.T) {
		var orig Claims[IDTokenClaims]
		fillForClone(t, reflect.ValueOf(&orig).Elem(), 3)
		cloned := cloneClaims(orig)
		require.Equal(t, orig, cloned)
		requireNoSharedMemory(t, reflect.ValueOf(orig), reflect.ValueOf(cloned), "claims")
	})
}

func fillForClone(t *testing.T, v reflect.Value, depth int) {
	switch v.Kind() {
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(1)
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 1, 1)
		fillForClone(t, s.Index(0), depth)
		v.Set(s)
	case reflect.Pointer:
		if depth > 0 {
			p := reflect.New(v.Type().Elem())
			fillForClone(t, p.Elem(), depth-1)
			v.Set(p)
		}
	case reflect.Struct:
		for _, field := range v.Fields() {
			if field.CanSet() {
				fillForClone(t, field, depth)
			}
		}
	default:
		t.Fatalf("unsupported kind %s in claims, extend clone and this test", v.Kind())
	}
}

func requireNoSharedMemory(t *testing.T, a, b reflect.Value, path string) {
	switch a.Kind() {
	case reflect.Slice:
		require.NotEqual(t, a.Pointer(), b.Pointer(), "%s shares its backing array", path)
		for i := range a.Len() {
			requireNoSharedMemory(t, a.Index(i), b.Index(i), fmt.Sprintf("%s[%d]", path, i))
		}
	case reflect.Pointer:
		if !a.IsNil() {
			require.NotEqual(t, a.Pointer(), b.Pointer(), "%s shares its pointer", path)
			requireNoSharedMemory(t, a.Elem(), b.Elem(), path)
		}
	case reflect.Struct:
		for i := range a.NumField() {
			requireNoSharedMemory(t, a.Field(i), b.Field(i), path+"."+a.Type().Field(i).Name)
		}
	}
}

func signExpired(t *testing.T) string {
	return signToken(t, firstKeyID, firstKey, time.Now().Add(-2*time.Minute))
}

func signFirst(t *testing.T) string {
	return signToken(t, firstKeyID, firstKey, time.Now().Add(1*time.Minute))
}

func signSecond(t *testing.T) string {
	return signToken(t, secondKeyId, secondKey, time.Now().Add(1*time.Minute))
}

func signToken(t *testing.T, keyID string, key *ecdsa.PrivateKey, exp time.Time) string {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       key,
	}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{
			"kid": keyID,
			"typ": TokenTypeID,
		},
	})
	require.NoError(t, err)

	token, err := jwt.Signed(signer).Claims(jwt.Claims{Audience: jwt.Audience{"stack:1"}, Expiry: jwt.NewNumericDate(exp)}).Serialize()
	require.NoError(t, err)

	return token
}
