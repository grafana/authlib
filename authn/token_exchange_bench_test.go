package authn

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// BenchmarkExchangeCacheHit measures Exchange when the token is already cached, as it is for
// most calls.
func BenchmarkExchangeCacheHit(b *testing.B) {
	minted := signAccessToken(b, time.Hour)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"token": minted}})
	}))
	b.Cleanup(srv.Close)
	c, err := NewTokenExchangeClient(TokenExchangeConfig{Token: "cap", TokenExchangeURL: srv.URL})
	if err != nil {
		b.Fatal(err)
	}
	for name, subject := range map[string]string{
		"on behalf of a subject": signSubjectToken(b, time.Hour, "user:1", nil),
		"without a subject":      "",
	} {
		r := TokenExchangeRequest{Namespace: "stacks-1", Audiences: []string{"iam.grafana.app"}, SubjectToken: subject}
		if _, err := c.Exchange(context.Background(), r); err != nil {
			b.Fatal(err)
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.Exchange(context.Background(), r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
