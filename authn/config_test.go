package authn

import (
	"flag"
	"testing"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

func TestVerifierConfig_RegisterFlags(t *testing.T) {
	var cfg VerifierConfig
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	cfg.RegisterFlags("test", fs)

	err := fs.Parse([]string{"-test.allowed-audiences", "a,b,c", "-test.verified-token-cache-size", "100"})
	require.NoError(t, err)
	require.Equal(t, jwt.Audience{"a", "b", "c"}, cfg.AllowedAudiences)
	require.Equal(t, 100, cfg.VerifiedTokenCacheSize)
}

func TestVerifierConfig_RegisterFlagsKeepsConfiguredCacheSize(t *testing.T) {
	cfg := VerifierConfig{VerifiedTokenCacheSize: 50}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	cfg.RegisterFlags("test", fs)

	require.NoError(t, fs.Parse(nil))
	require.Equal(t, 50, cfg.VerifiedTokenCacheSize)
}

func TestKeyRetrieverConfig_RegisterFlags(t *testing.T) {
	var cfg KeyRetrieverConfig
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	cfg.RegisterFlags("test", fs)

	err := fs.Parse([]string{"-test.signing-keys-url", "http://127.0.0.1/keys"})
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1/keys", cfg.SigningKeysURL)
}

func TestTokenExchangeConfig_RegisterFlags(t *testing.T) {
	var cfg TokenExchangeConfig
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	cfg.RegisterFlags("test", fs)

	err := fs.Parse([]string{"-test.token", "my-token", "-test.token-exchange-url", "http://127.0.0.1/token"})
	require.NoError(t, err)
	require.Equal(t, "my-token", cfg.Token)
	require.Equal(t, "http://127.0.0.1/token", cfg.TokenExchangeURL)
}
