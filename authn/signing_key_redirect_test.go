package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

// These tests describe the required behavior for signing-key fetches.
// They fail while a redirect away from the configured URL can supply a key
// that verifies access tokens or ID tokens, including a key that was cached
// from that redirect.

func TestRedirectedSigningKeyIsNotTrusted(t *testing.T) {
	t.Parallel()

	signingKey := newRedirectTestKey(t)
	const keyID = "redirected-signing-key"

	attacker := httptest.NewServer(signingKeyHandler(t, signingKey, keyID))
	t.Cleanup(attacker.Close)

	attackerURL, err := url.Parse(attacker.URL)
	require.NoError(t, err)

	cases := []struct {
		name     string
		status   int
		location string
	}{
		{name: "301 absolute", status: http.StatusMovedPermanently, location: attacker.URL},
		{name: "302 absolute", status: http.StatusFound, location: attacker.URL},
		{name: "303 absolute", status: http.StatusSeeOther, location: attacker.URL},
		{name: "307 absolute", status: http.StatusTemporaryRedirect, location: attacker.URL},
		{name: "308 absolute", status: http.StatusPermanentRedirect, location: attacker.URL},
		{name: "302 scheme-relative", status: http.StatusFound, location: "//" + attackerURL.Host + "/"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			configured := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, tc.location, tc.status)
			}))
			t.Cleanup(configured.Close)

			assertRedirectedKeyRejected(t, configured.URL, signingKey, keyID)
		})
	}
}

func TestSameHostRedirectedSigningKeyIsNotTrusted(t *testing.T) {
	t.Parallel()

	signingKey := newRedirectTestKey(t)
	const keyID = "same-host-redirected-signing-key"

	configured := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/keys":
			http.Redirect(w, r, "/other", http.StatusFound)
		case "/other":
			writeSigningKeys(t, w, signingKey, keyID)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(configured.Close)

	assertRedirectedKeyRejected(t, configured.URL+"/keys", signingKey, keyID)
}

func assertRedirectedKeyRejected(t *testing.T, signingKeysURL string, signingKey *ecdsa.PrivateKey, keyID string) {
	t.Helper()

	retriever := NewKeyRetriever(KeyRetrieverConfig{SigningKeysURL: signingKeysURL})
	accessVerifier := NewAccessTokenVerifier(VerifierConfig{AllowedAudiences: jwt.Audience{"stack:1"}}, retriever)
	idVerifier := NewIDTokenVerifier(VerifierConfig{}, retriever)

	accessToken := signRedirectTestToken(t, signingKey, keyID, TokenTypeAccess,
		jwt.Claims{
			Audience: jwt.Audience{"stack:1"},
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
		AccessTokenClaims{Namespace: "stacks-1"},
	)
	idToken := signRedirectTestToken(t, signingKey, keyID, TokenTypeID,
		jwt.Claims{
			Subject: "user:1",
			Expiry:  jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
		IDTokenClaims{Namespace: "stacks-1", Identifier: "1", Type: "user"},
	)

	// Repeat after the first attempt so a key cached from the redirect is still rejected.
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		accessClaims, accessErr := accessVerifier.Verify(ctx, accessToken)
		idClaims, idErr := idVerifier.Verify(ctx, idToken)
		fetched, fetchErr := retriever.Get(ctx, keyID)
		cancel()

		require.Error(t, accessErr, "access token signed by a redirected key was accepted on attempt %d", attempt+1)
		require.Nil(t, accessClaims)
		require.Error(t, idErr, "id token signed by a redirected key was accepted on attempt %d", attempt+1)
		require.Nil(t, idClaims)
		require.Error(t, fetchErr, "Get returned a signing key fetched via redirect on attempt %d", attempt+1)
		require.Nil(t, fetched)
	}
}

func newRedirectTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func signRedirectTestToken(t *testing.T, key *ecdsa.PrivateKey, keyID, tokenType string, claims ...any) string {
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

func signingKeyHandler(t *testing.T, key *ecdsa.PrivateKey, keyID string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeSigningKeys(t, w, key, keyID)
	})
}

func writeSigningKeys(t *testing.T, w http.ResponseWriter, key *ecdsa.PrivateKey, keyID string) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	require.NoError(t, json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       key.Public(),
		KeyID:     keyID,
		Algorithm: string(jose.ES256),
		Use:       "sig",
	}}}))
}
