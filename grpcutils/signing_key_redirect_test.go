package grpcutils

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/metadata"

	"github.com/grafana/authlib/authn"
)

// NewAuthenticator builds its own HTTP client, both with TLS verification and
// with verification disabled. Neither client may treat a redirect target as
// the signing-key source. These tests fail while that redirect is followed.

func TestAuthenticatorRejectsRedirectedSigningKey(t *testing.T) {
	t.Parallel()

	t.Run("default client", func(t *testing.T) {
		t.Parallel()
		assertAuthenticatorRejectsRedirect(t, false, false)
	})

	t.Run("insecure client", func(t *testing.T) {
		t.Parallel()
		assertAuthenticatorRejectsRedirect(t, true, false)
	})

	t.Run("insecure client over TLS", func(t *testing.T) {
		t.Parallel()
		assertAuthenticatorRejectsRedirect(t, true, true)
	})
}

func assertAuthenticatorRejectsRedirect(t *testing.T, allowInsecure, useTLS bool) {
	t.Helper()

	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	const keyID = "redirected-signing-key"

	newServer := httptest.NewServer
	if useTLS {
		newServer = httptest.NewTLSServer
	}

	attacker := newServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key:       signingKey.Public(),
			KeyID:     keyID,
			Algorithm: string(jose.ES256),
			Use:       "sig",
		}}}))
	}))
	t.Cleanup(attacker.Close)

	configured := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL, http.StatusFound)
	}))
	t.Cleanup(configured.Close)

	authenticate := NewAuthenticator(&AuthenticatorConfig{
		SigningKeysURL:   configured.URL,
		AllowedAudiences: []string{"stack:1"},
		AllowInsecure:    allowInsecure,
	}, noop.NewTracerProvider().Tracer("signing-key-redirect"))

	accessToken := signAuthenticatorTestToken(t, signingKey, keyID, authn.TokenTypeAccess,
		jwt.Claims{
			Audience: jwt.Audience{"stack:1"},
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
		authn.AccessTokenClaims{Namespace: "stacks-1"},
	)
	idToken := signAuthenticatorTestToken(t, signingKey, keyID, authn.TokenTypeID,
		jwt.Claims{
			Subject: "user:1",
			Expiry:  jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
		authn.IDTokenClaims{Namespace: "stacks-1", Identifier: "1", Type: "user"},
	)

	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(
			"X-Access-Token", accessToken,
			"X-Id-Token", idToken,
		))
		authenticated, authErr := authenticate(ctx)
		cancel()

		require.Error(t, authErr, "authenticator accepted a token signed by a redirected key on attempt %d", attempt+1)
		require.Nil(t, authenticated)
	}
}

func signAuthenticatorTestToken(t *testing.T, key *ecdsa.PrivateKey, keyID, tokenType string, claims ...any) string {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{
			"kid": keyID,
			"typ": tokenType,
		},
	})
	require.NoError(t, err)

	builder := jwt.Signed(signer)
	for _, claim := range claims {
		builder = builder.Claims(claim)
	}
	token, err := builder.Serialize()
	require.NoError(t, err)
	return token
}
