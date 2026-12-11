package authn

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

func benchVerifierConfig(audiences []string, cacheSize int) VerifierConfig {
	return VerifierConfig{AllowedAudiences: audiences, VerifiedTokenCacheSize: cacheSize}
}

func benchNamespaces(n int) []string {
	ns := make([]string, n)
	for i := range ns {
		ns[i] = fmt.Sprintf("stacks-%d", i)
	}
	return ns
}

func benchKeys(b *testing.B) KeyRetriever {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: firstKey.Public(), KeyID: firstKeyID, Algorithm: string(jose.ES256)},
		}})
	}))
	b.Cleanup(server.Close)
	keys := NewKeyRetriever(KeyRetrieverConfig{SigningKeysURL: server.URL})
	// Fetch the JWKS before timing, so no case pays for it.
	_, err := keys.Get(context.Background(), firstKeyID)
	require.NoError(b, err)
	return keys
}

func benchSign(b testing.TB, typ TokenType, std jwt.Claims, rest any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: firstKey}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{"kid": firstKeyID, "typ": typ},
	})
	require.NoError(b, err)
	token, err := jwt.Signed(signer).Claims(std).Claims(rest).Serialize()
	require.NoError(b, err)
	return token
}

// benchAccessTokens returns n distinct access tokens shaped like the ones
// storage-api receives: on-behalf-of a user, with scopes and permissions.
func benchAccessTokens(b *testing.B, n int) []string {
	exp := jwt.NewNumericDate(time.Now().Add(time.Hour))
	tokens := make([]string, n)
	for i := range tokens {
		tokens[i] = benchSign(b, TokenTypeAccess, jwt.Claims{
			Issuer:   "http://auth-api",
			Subject:  "access-policy:grafana",
			Audience: jwt.Audience{"storage", "search"},
			Expiry:   exp,
			IssuedAt: jwt.NewNumericDate(time.Now()),
			ID:       fmt.Sprintf("at-%d", i),
		}, AccessTokenClaims{
			Namespace:            fmt.Sprintf("stacks-%d", i),
			Scopes:               []string{"group:dashboard.grafana.app", "group:folder.grafana.app", "group:iam.grafana.app"},
			Permissions:          []string{"dashboards:read", "dashboards:write", "folders:read", "folders:write"},
			DelegatedPermissions: []string{"dashboards:read", "dashboards:write", "folders:read", "folders:write", "datasources:query"},
			ServiceIdentity:      "grafana",
			Actor: &ActorClaims{
				Subject: "user:abcdef0123456789",
				IDTokenClaims: IDTokenClaims{
					Identifier: "abcdef0123456789", Type: "user", Namespace: fmt.Sprintf("stacks-%d", i),
					Email: "someone@example.com", Username: "someone", DisplayName: "Some One", Role: "Editor",
				},
			},
		})
	}
	return tokens
}

func benchIDToken(b *testing.B, namespace string) string {
	return benchSign(b, TokenTypeID, jwt.Claims{
		Issuer:   "http://grafana",
		Subject:  "user:abcdef0123456789",
		Audience: jwt.Audience{namespace},
		Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(time.Now()),
	}, IDTokenClaims{
		Identifier: "abcdef0123456789", Type: "user", Namespace: namespace, AuthenticatedBy: "password",
		Email: "someone@example.com", Username: "someone", DisplayName: "Some One", Role: "Editor",
		Groups: []string{"team-a", "team-b"},
	})
}

func BenchmarkVerifyAccessToken(b *testing.B) {
	cases := []struct {
		name      string
		tokens    int
		cacheSize int
	}{
		{"hit/cache=off", 100, 0},
		{"hit/cache=on", 100, 10_000},
		// More distinct tokens than cache entries: every call misses and evicts.
		{"miss-thrash/cache=off", 4096, 0},
		{"miss-thrash/cache=on", 4096, 1024},
	}
	keys := benchKeys(b)
	for _, c := range cases {
		tokens := benchAccessTokens(b, c.tokens)
		namespaces := benchNamespaces(c.tokens)
		v := NewAccessTokenVerifier(benchVerifierConfig([]string{"storage"}, c.cacheSize), keys)
		// Fill the cache, so hit cases hit from the first timed iteration.
		for _, token := range tokens {
			_, err := v.Verify(context.Background(), token)
			require.NoError(b, err)
		}
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				claims, err := v.Verify(context.Background(), tokens[i%len(tokens)])
				if err != nil || claims.Rest.Namespace != namespaces[i%len(tokens)] {
					b.Fatalf("unexpected claims: %v %v", claims, err)
				}
				i++
			}
		})
	}
}

// BenchmarkDefaultAuthenticate runs what the storage-api gRPC interceptor runs:
// access token and id token from gRPC metadata through DefaultAuthenticator.
func BenchmarkDefaultAuthenticate(b *testing.B) {
	keys := benchKeys(b)
	const n = 100
	ats := benchAccessTokens(b, n)
	namespaces := benchNamespaces(n)
	providers := make([]TokenProvider, n)
	for i := range providers {
		providers[i] = NewGRPCTokenProvider(metadata.Pairs(
			metadataKeyAccessToken, ats[i],
			metadataKeyIDTokenMetadata, benchIDToken(b, namespaces[i]),
		))
	}
	for _, size := range []int{0, 10_000} {
		auth := NewDefaultAuthenticator(
			NewAccessTokenVerifier(benchVerifierConfig([]string{"storage"}, size), keys),
			NewIDTokenVerifier(benchVerifierConfig(nil, size), keys),
		)
		for _, p := range providers {
			_, err := auth.Authenticate(context.Background(), p)
			require.NoError(b, err)
		}
		name := "cache=off"
		if size > 0 {
			name = "cache=on"
		}
		b.Run("serial/"+name, func(b *testing.B) {
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				info, err := auth.Authenticate(context.Background(), providers[i%n])
				if err != nil || info.GetNamespace() != namespaces[i%n] {
					b.Fatalf("unexpected auth info: %v %v", info, err)
				}
				i++
			}
		})
		b.Run("parallel/"+name, func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				i := 0
				for pb.Next() {
					info, err := auth.Authenticate(context.Background(), providers[i%n])
					if err != nil || info.GetUID() == "" {
						b.Errorf("unexpected auth info: %v %v", info, err)
						return
					}
					i++
				}
			})
		})
	}
}
