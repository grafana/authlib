package grpcutils

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/metadata"

	"github.com/grafana/authlib/authn"
)

type countingKeyRetriever struct {
	mu   sync.Mutex
	keys map[string]*jose.JSONWebKey
	gets map[string]int
}

func (k *countingKeyRetriever) Get(_ context.Context, keyID string) (*jose.JSONWebKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.gets[keyID]++
	return k.keys[keyID], nil
}

func TestNewAuthenticator_VerifiedTokenCache(t *testing.T) {
	atKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	idKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	exp := jwt.NewNumericDate(time.Now().Add(time.Hour))
	at := sign(t, atKey, "at-key", authn.TokenTypeAccess, jwt.Claims{Subject: "access-policy:1", Audience: jwt.Audience{"storage"}, Expiry: exp}, authn.AccessTokenClaims{Namespace: "stacks-1"})
	id := sign(t, idKey, "id-key", authn.TokenTypeID, jwt.Claims{Subject: "user:1", Expiry: exp}, authn.IDTokenClaims{Namespace: "stacks-1", Type: "user", Identifier: "1"})
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("X-Access-Token", at, "X-Id-Token", id))

	for _, c := range []struct {
		cacheSize int
		wantGets  int
	}{{cacheSize: 0, wantGets: 2}, {cacheSize: 10, wantGets: 1}} {
		keys := &countingKeyRetriever{
			keys: map[string]*jose.JSONWebKey{
				"at-key": {Key: atKey.Public(), KeyID: "at-key", Algorithm: string(jose.ES256)},
				"id-key": {Key: idKey.Public(), KeyID: "id-key", Algorithm: string(jose.ES256)},
			},
			gets: map[string]int{},
		}
		authenticate := NewAuthenticatorInterceptor(newDefaultAuthenticator(&AuthenticatorConfig{
			AllowedAudiences:       []string{"storage"},
			VerifiedTokenCacheSize: c.cacheSize,
		}, keys), noop.NewTracerProvider().Tracer(""))

		for range 2 {
			_, err := authenticate(ctx)
			require.NoError(t, err)
		}
		require.Equal(t, map[string]int{"at-key": c.wantGets, "id-key": c.wantGets}, keys.gets, "cache size %d", c.cacheSize)
	}
}

func sign(t *testing.T, key *ecdsa.PrivateKey, keyID string, typ authn.TokenType, std jwt.Claims, rest any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{"kid": keyID, "typ": typ},
	})
	require.NoError(t, err)
	token, err := jwt.Signed(signer).Claims(std).Claims(rest).Serialize()
	require.NoError(t, err)
	return token
}
