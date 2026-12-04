package authn

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/go-jose/go-jose/v4"
	josejson "github.com/go-jose/go-jose/v4/json"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

func TestIsUnauthenticatedErr(t *testing.T) {
	for _, err := range []error{
		ErrParseToken, ErrExpiredToken, ErrInvalidTokenType, ErrInvalidSigningKey,
		ErrInvalidAudience, ErrMissingRequiredToken, jose.ErrCryptoFailure,
		jwt.ErrNotValidYet, jwt.ErrIssuedInTheFuture, jwt.ErrExpired,
		jwt.ErrInvalidAudience, jwt.ErrInvalidIssuer, jwt.ErrInvalidSubject,
		jwt.ErrInvalidID, jwt.ErrInvalidClaims, jwt.ErrInvalidContentType,
		jwt.ErrUnmarshalAudience, jwt.ErrUnmarshalNumericDate,
	} {
		t.Run(err.Error(), func(t *testing.T) {
			require.True(t, IsUnauthenticatedErr(err))
			require.True(t, IsUnauthenticatedErr(fmt.Errorf("verification: %w", err)))
		})
	}
	for _, err := range []error{nil, ErrFetchingSigningKey, context.Canceled, context.DeadlineExceeded, errors.New("unavailable")} {
		require.False(t, IsUnauthenticatedErr(err))
		if err != nil {
			require.False(t, IsUnauthenticatedErr(fmt.Errorf("verification: %w", err)))
		}
	}

	var claims AccessTokenClaims
	decodeErr := josejson.Unmarshal([]byte(`{"namespace":123}`), &claims)
	require.Error(t, decodeErr)
	require.False(t, IsUnauthenticatedErr(fmt.Errorf("%w: %w", ErrFetchingSigningKey, decodeErr)),
		"malformed signing keys are an operational failure, not invalid credentials")
}

func TestIsUnauthenticatedErrFromVerifier(t *testing.T) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: firstKey},
		(&jose.SignerOptions{}).WithType(jose.ContentType(TokenTypeAccess)).WithHeader("kid", firstKeyID))
	require.NoError(t, err)
	keys := classificationKeyRetriever{key: &jose.JSONWebKey{Key: firstKey.Public(), KeyID: firstKeyID}}
	for _, tt := range []struct {
		name    string
		payload string
	}{
		{"malformed JSON", `{"aud":"my-app",`},
		{"invalid subject", `{"aud":"my-app","sub":123}`},
		{"invalid namespace", `{"aud":"my-app","namespace":123}`},
		{"invalid scopes", `{"aud":"my-app","scopes":"invalid"}`},
		{"invalid audience type", `{"aud":123}`},
		{"invalid expiry type", `{"aud":"my-app","exp":"invalid"}`},
		{"not yet valid", `{"aud":"my-app","nbf":4102444800}`},
		{"issued in the future", `{"aud":"my-app","iat":4102444800}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			signed, err := signer.Sign([]byte(tt.payload))
			require.NoError(t, err)
			token, err := signed.CompactSerialize()
			require.NoError(t, err)
			cfg := VerifierConfig{AllowedAudiences: []string{"my-app"}}
			for _, verifier := range []Verifier[AccessTokenClaims]{
				NewAccessTokenVerifier(cfg, keys), NewUnsafeAccessTokenVerifier(cfg),
			} {
				_, err := verifier.Verify(context.Background(), token)
				require.Error(t, err)
				require.True(t, IsUnauthenticatedErr(fmt.Errorf("failed to verify access token: %w", err)), "%T: %v", verifier, err)
			}
		})
	}

	token, err := jwt.Signed(signer).Claims(jwt.Claims{Audience: jwt.Audience{"my-app"}}).Serialize()
	require.NoError(t, err)
	_, err = NewAccessTokenVerifier(VerifierConfig{}, classificationKeyRetriever{
		key: &jose.JSONWebKey{Key: secondKey.Public(), KeyID: firstKeyID},
	}).Verify(context.Background(), token)
	require.ErrorIs(t, err, jose.ErrCryptoFailure)
	require.True(t, IsUnauthenticatedErr(err))

	_, err = NewAccessTokenVerifier(VerifierConfig{}, classificationKeyRetriever{err: ErrFetchingSigningKey}).Verify(context.Background(), token)
	require.ErrorIs(t, err, ErrFetchingSigningKey)
	require.False(t, IsUnauthenticatedErr(err))
}

type classificationKeyRetriever struct {
	key *jose.JSONWebKey
	err error
}

func (k classificationKeyRetriever) Get(context.Context, string) (*jose.JSONWebKey, error) {
	return k.key, k.err
}
