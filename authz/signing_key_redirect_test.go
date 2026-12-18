package authz

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/grafana/authlib/authn"
)

// The enforcement client verifies ID tokens with a key retriever that uses
// httpclient.New. A redirect from the configured JWKS URL must not authorize
// the caller. This test fails while the redirected key is accepted.

func TestEnforcementClientRejectsRedirectedSigningKey(t *testing.T) {
	t.Parallel()

	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	const keyID = "redirected-signing-key"

	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key:       signingKey.Public(),
			KeyID:     keyID,
			Algorithm: string(jose.ES256),
			Use:       "sig",
		}}}))
	}))
	t.Cleanup(attacker.Close)

	configured := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL, http.StatusFound)
	}))
	t.Cleanup(configured.Close)

	var apiHits atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		apiHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(map[string]map[string][]string{
			"1": {"dashboards:read": {"dashboards:uid:1"}},
		}))
	}))
	t.Cleanup(api.Close)

	client, err := NewEnforcementClient(Config{
		APIURL:  api.URL,
		Token:   "placeholder",
		JWKsURL: configured.URL,
	})
	require.NoError(t, err)

	idToken := signEnforcementTestToken(t, signingKey, keyID)

	for attempt := 0; attempt < 2; attempt++ {
		hitsBefore := apiHits.Load()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		allowed, accessErr := client.HasAccess(ctx, idToken, "dashboards:read")
		cancel()

		require.Error(t, accessErr, "enforcement client accepted an id token signed by a redirected key on attempt %d", attempt+1)
		require.False(t, allowed, "enforcement client granted access from a redirected signing key on attempt %d", attempt+1)
		require.Equal(t, hitsBefore, apiHits.Load(), "permissions API was called with an id token signed by a redirected key on attempt %d", attempt+1)
	}
}

func signEnforcementTestToken(t *testing.T, key *ecdsa.PrivateKey, keyID string) string {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{
			"kid": keyID,
			"typ": authn.TokenTypeID,
		},
	})
	require.NoError(t, err)

	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Subject: "user:1",
		Expiry:  jwt.NewNumericDate(time.Now().Add(time.Minute)),
	}).Serialize()
	require.NoError(t, err)
	return token
}
