package authn

import (
	"flag"
	"strings"

	"github.com/go-jose/go-jose/v4/jwt"
)

type VerifierConfig struct {
	AllowedAudiences jwt.Audience `yaml:"allowedAudiences"`
	// VerifiedTokenCacheSize is the number of verified tokens to keep, so repeated
	// tokens skip signature verification and claims decoding. 0 disables the cache.
	// Expiry is checked when a token is looked up; an entry that is not requested
	// again stays in memory until newer tokens evict it.
	// A cached token does not call the KeyRetriever, so it stays accepted after its
	// signing key is revoked, until it expires or is evicted.
	// Only access and id token claims are cached; other claim types ignore this.
	VerifiedTokenCacheSize int `yaml:"verifiedTokenCacheSize"`
}

func (c *VerifierConfig) RegisterFlags(prefix string, fs *flag.FlagSet) {
	fs.Func(prefix+".allowed-audiences", "Specifies a comma-separated list of allowed audiences.", func(v string) error {
		c.AllowedAudiences = jwt.Audience(strings.Split(v, ","))
		return nil
	})
	fs.IntVar(&c.VerifiedTokenCacheSize, prefix+".verified-token-cache-size", c.VerifiedTokenCacheSize, "Number of verified tokens to cache. Expiry is checked on lookup; unrequested entries stay until evicted. 0 disables the cache.")
}

type KeyRetrieverConfig struct {
	SigningKeysURL string `yaml:"signingKeysUrl"`
}

func (c *KeyRetrieverConfig) RegisterFlags(prefix string, fs *flag.FlagSet) {
	fs.StringVar(&c.SigningKeysURL, prefix+".signing-keys-url", "", "URL to jwks endpoint.")
}

type TokenExchangeConfig struct {
	// Token used to perform the exchange request.
	Token string `yaml:"token"`
	// Url called to perform exchange request.
	TokenExchangeURL string `yaml:"tokenExchangeUrl"`
}

func (c *TokenExchangeConfig) RegisterFlags(prefix string, fs *flag.FlagSet) {
	fs.StringVar(&c.Token, prefix+".token", "", "Token used to perform the exchange request.")
	fs.StringVar(&c.TokenExchangeURL, prefix+".token-exchange-url", "", "Url called to perform exchange request.")
}
