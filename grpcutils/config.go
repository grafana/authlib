package grpcutils

type AuthenticatorConfig struct {
	SigningKeysURL   string
	AllowedAudiences []string
	AllowInsecure    bool
	// VerifiedTokenCacheSize is passed to the access and id token verifiers, see [authn.VerifierConfig].
	VerifiedTokenCacheSize int
}
