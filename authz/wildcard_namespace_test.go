package authz

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/grafana/authlib/authn"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/cache"
	"github.com/grafana/authlib/types"
)

// These tests specify the namespace binding for on-behalf-of access tokens.
// They fail while a wildcard access-token namespace is copied onto a user,
// service-account, or anonymous actor and then accepted for every namespace
// the caller asks about.

const (
	wildcardNamespaceAudience = "resource-server"
	wildcardSigningKeyID      = "ephemeral-signing-key"
	actorHomeNamespace        = "stacks-1"
)

func TestWildcardOnBehalfOfTokenDoesNotAuthorizeOtherNamespaces(t *testing.T) {
	fx := newWildcardTokenFixture(t)
	authenticator := authn.NewDefaultAuthenticator(
		authn.NewAccessTokenVerifier(authn.VerifierConfig{AllowedAudiences: []string{wildcardNamespaceAudience}}, fx.keys),
		authn.NewIDTokenVerifier(authn.VerifierConfig{}, fx.keys),
	)

	cases := []struct {
		name  string
		typ   types.IdentityType
		id    string
		actor *authn.ActorClaims
		grpc  bool
		home  string
		extra []string
	}{
		{
			name:  "user via http access token",
			typ:   types.TypeUser,
			id:    "1",
			actor: identityActor(types.TypeUser, "1", actorHomeNamespace, "team-1"),
			home:  actorHomeNamespace,
			extra: []string{"stacks-2", "org-9", "default", ""},
		},
		{
			name:  "user via grpc access token",
			typ:   types.TypeUser,
			id:    "1",
			actor: identityActor(types.TypeUser, "1", actorHomeNamespace, "team-1"),
			grpc:  true,
			home:  actorHomeNamespace,
			extra: []string{"stacks-2"},
		},
		{
			name:  "service account",
			typ:   types.TypeServiceAccount,
			id:    "1",
			actor: identityActor(types.TypeServiceAccount, "1", actorHomeNamespace, "team-1"),
			home:  actorHomeNamespace,
			extra: []string{"stacks-2", "org-9"},
		},
		{
			name:  "anonymous",
			typ:   types.TypeAnonymous,
			id:    "1",
			actor: identityActor(types.TypeAnonymous, "1", actorHomeNamespace, ""),
			home:  actorHomeNamespace,
			extra: []string{"stacks-2"},
		},
		{
			name: "nested user actor",
			typ:  types.TypeUser,
			id:   "1",
			actor: &authn.ActorClaims{
				Subject: "access-policy:caller",
				IDTokenClaims: authn.IDTokenClaims{
					Type:       types.TypeAccessPolicy,
					Identifier: "caller",
					Namespace:  "*",
				},
				Actor: identityActor(types.TypeUser, "1", actorHomeNamespace, "team-1"),
			},
			home:  actorHomeNamespace,
			extra: []string{"stacks-2"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := fx.signAccessToken(t, authn.AccessTokenClaims{
				Namespace:            "*",
				DelegatedPermissions: onBehalfOfDelegatedPermissions(),
				Actor:                tc.actor,
			})
			info := authenticateAccessToken(t, authenticator, token, "", tc.grpc)
			require.Equal(t, tc.typ, info.GetIdentityType())
			require.Equal(t, tc.typ.String()+":"+tc.id, info.GetUID())

			for _, victim := range tc.extra {
				t.Run("refuses "+namespaceLabel(victim), func(t *testing.T) {
					assertNamespaceRefused(t, info, victim)
				})
			}
			t.Run("allows actor namespace", func(t *testing.T) {
				assertNamespaceAuthorized(t, info, tc.home)
			})
		})
	}
}

func TestUserActorWildcardNamespaceIsNotEveryNamespace(t *testing.T) {
	fx := newWildcardTokenFixture(t)
	authenticator := authn.NewDefaultAuthenticator(
		authn.NewAccessTokenVerifier(authn.VerifierConfig{AllowedAudiences: []string{wildcardNamespaceAudience}}, fx.keys),
		authn.NewIDTokenVerifier(authn.VerifierConfig{}, fx.keys),
	)
	token := fx.signAccessToken(t, authn.AccessTokenClaims{
		Namespace:            "*",
		DelegatedPermissions: onBehalfOfDelegatedPermissions(),
		Actor:                identityActor(types.TypeUser, "1", "*", "team-1"),
	})
	info := authenticateAccessToken(t, authenticator, token, "", false)
	require.Equal(t, types.TypeUser, info.GetIdentityType())
	require.Equal(t, "user:1", info.GetUID())

	for _, victim := range []string{"stacks-2", "org-9", "default", actorHomeNamespace} {
		t.Run("refuses "+namespaceLabel(victim), func(t *testing.T) {
			assertNamespaceRefused(t, info, victim)
		})
	}
}

func TestAccessTokenAuthenticatorIgnoresIDTokenAndKeepsActorNamespace(t *testing.T) {
	fx := newWildcardTokenFixture(t)
	authenticator := authn.NewAccessTokenAuthenticator(
		authn.NewAccessTokenVerifier(authn.VerifierConfig{AllowedAudiences: []string{wildcardNamespaceAudience}}, fx.keys),
	)
	accessToken := fx.signAccessToken(t, authn.AccessTokenClaims{
		Namespace:            "*",
		DelegatedPermissions: onBehalfOfDelegatedPermissions(),
		Actor:                identityActor(types.TypeUser, "1", actorHomeNamespace, "team-1"),
	})
	// A separate ID token for a different namespace must not widen or replace the actor.
	idToken := fx.signIDToken(t, "user:9", authn.IDTokenClaims{
		Identifier: "9",
		Type:       types.TypeUser,
		Namespace:  "stacks-9",
	})
	info := authenticateAccessToken(t, authenticator, accessToken, idToken, false)
	require.Equal(t, types.TypeUser, info.GetIdentityType())
	require.Equal(t, "user:1", info.GetUID())

	t.Run("refuses id token namespace", func(t *testing.T) {
		assertNamespaceRefused(t, info, "stacks-9")
	})
	t.Run("refuses other namespace", func(t *testing.T) {
		assertNamespaceRefused(t, info, "stacks-2")
	})
	t.Run("allows actor namespace", func(t *testing.T) {
		assertNamespaceAuthorized(t, info, actorHomeNamespace)
	})
}

func TestIDTokenNamespaceStaysBoundWhenAccessTokenIsWildcard(t *testing.T) {
	fx := newWildcardTokenFixture(t)
	authenticator := authn.NewDefaultAuthenticator(
		authn.NewAccessTokenVerifier(authn.VerifierConfig{AllowedAudiences: []string{wildcardNamespaceAudience}}, fx.keys),
		authn.NewIDTokenVerifier(authn.VerifierConfig{}, fx.keys),
	)
	accessToken := fx.signAccessToken(t, authn.AccessTokenClaims{
		Namespace:            "*",
		DelegatedPermissions: onBehalfOfDelegatedPermissions(),
		Actor:                identityActor(types.TypeUser, "99", "stacks-99", ""),
	})
	idToken := fx.signIDToken(t, "user:1", authn.IDTokenClaims{
		Identifier: "1",
		Type:       types.TypeUser,
		Namespace:  actorHomeNamespace,
	})
	info := authenticateAccessToken(t, authenticator, accessToken, idToken, false)
	require.Equal(t, types.TypeUser, info.GetIdentityType())
	require.Equal(t, "user:1", info.GetUID())
	require.Equal(t, actorHomeNamespace, info.GetNamespace())

	t.Run("refuses other namespace", func(t *testing.T) {
		assertNamespaceRefused(t, info, "stacks-2")
	})
	t.Run("allows id token namespace", func(t *testing.T) {
		assertNamespaceAuthorized(t, info, actorHomeNamespace)
	})
}

func assertNamespaceRefused(t *testing.T, info types.AuthInfo, namespace string) {
	t.Helper()
	ctx := context.Background()

	t.Run("check", func(t *testing.T) {
		client, rec := newRecordingAuthzClient()
		res, err := client.Check(ctx, info, types.CheckRequest{
			Namespace: namespace,
			Group:     "dashboards.grafana.app",
			Resource:  "dashboards",
			Verb:      "get",
			Name:      "dash",
			SkipCache: true,
		}, "folder")
		require.Emptyf(t, rec.checks, "Check consulted authorization: %s", formatChecks(rec.checks))
		require.ErrorIs(t, err, ErrNamespaceMismatch)
		require.False(t, res.Allowed)
	})

	t.Run("compile", func(t *testing.T) {
		client, rec := newRecordingAuthzClient()
		checker, _, err := client.Compile(ctx, info, types.ListRequest{
			Namespace: namespace,
			Group:     "dashboards.grafana.app",
			Resource:  "dashboards",
			Verb:      "get",
			SkipCache: true,
		})
		require.Emptyf(t, rec.lists, "Compile consulted authorization: %s", formatLists(rec.lists))
		require.ErrorIs(t, err, ErrNamespaceMismatch)
		require.Nil(t, checker)
	})

	t.Run("batch check", func(t *testing.T) {
		client, rec := newRecordingAuthzClient()
		res, err := client.BatchCheck(ctx, info, types.BatchCheckRequest{
			Namespace: namespace,
			SkipCache: true,
			Checks: []types.BatchCheckItem{{
				CorrelationID: "dash",
				Verb:          "get",
				Group:         "dashboards.grafana.app",
				Resource:      "dashboards",
				Name:          "dash",
				Folder:        "folder",
			}},
		})
		require.Emptyf(t, rec.batches, "BatchCheck consulted authorization: %s", formatBatches(rec.batches))
		require.ErrorIs(t, err, ErrNamespaceMismatch)
		require.Empty(t, res.Results)
	})

	t.Run("get user permissions", func(t *testing.T) {
		client, rec := newRecordingAuthzClient()
		res, err := client.GetUserPermissions(ctx, info, types.GetUserPermissionsRequest{
			Namespace: namespace,
			SkipCache: true,
		})
		require.Zerof(t, rec.userPermissionCalls, "GetUserPermissions consulted authorization: %s", formatUserPermissions(rec.userPermissions))
		require.ErrorIs(t, err, ErrNamespaceMismatch)
		require.Empty(t, res.Permissions)
	})

	t.Run("invalidate user permissions", func(t *testing.T) {
		client, _ := newRecordingAuthzClient()
		key := userPermissionsCacheKey(info.GetUID(), info.GetGroups(), namespace)
		payload := []byte("victim-tenant-permissions")
		require.NoError(t, client.cache.Set(ctx, key, payload, time.Minute))

		err := client.InvalidateUserPermissions(ctx, info, types.GetUserPermissionsRequest{Namespace: namespace})

		got, getErr := client.cache.Get(ctx, key)
		require.NoErrorf(t, getErr, "InvalidateUserPermissions removed cached permissions for %q before refusing", namespaceLabel(namespace))
		require.Equal(t, payload, got)
		require.ErrorIs(t, err, ErrNamespaceMismatch)
	})

	t.Run("filter", func(t *testing.T) {
		client, rec := newRecordingAuthzClient()
		items := []namedResource{{name: "secret", namespace: namespace}}
		var yielded []string
		var ferr error
		for item, err := range FilterAuthorized(types.WithAuthInfo(ctx, info), client, sliceSeq(items), func(item namedResource) BatchCheckItem {
			return BatchCheckItem{
				Name:      item.name,
				Namespace: item.namespace,
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "get",
				Folder:    "folder",
			}
		}) {
			if err != nil {
				ferr = err
				continue
			}
			yielded = append(yielded, item.name)
		}
		require.Emptyf(t, rec.batches, "FilterAuthorized consulted authorization: %s", formatBatches(rec.batches))
		require.ErrorIs(t, ferr, ErrNamespaceMismatch)
		require.Empty(t, yielded)
	})
}

func assertNamespaceAuthorized(t *testing.T, info types.AuthInfo, namespace string) {
	t.Helper()
	require.Equal(t, namespace, info.GetNamespace())

	client, rec := newRecordingAuthzClient()
	res, err := client.Check(context.Background(), info, types.CheckRequest{
		Namespace: namespace,
		Group:     "dashboards.grafana.app",
		Resource:  "dashboards",
		Verb:      "get",
		Name:      "dash",
		SkipCache: true,
	}, "folder")
	require.NoError(t, err)
	require.True(t, res.Allowed)
	require.Len(t, rec.checks, 1)
	require.Equal(t, info.GetUID(), rec.checks[0].GetSubject())
	require.Equal(t, namespace, rec.checks[0].GetNamespace())
}

func identityActor(typ types.IdentityType, id, namespace, group string) *authn.ActorClaims {
	claims := authn.IDTokenClaims{
		Identifier: id,
		Type:       typ,
		Namespace:  namespace,
	}
	if group != "" {
		claims.Groups = []string{group}
	}
	return &authn.ActorClaims{
		Subject:       typ.String() + ":" + id,
		IDTokenClaims: claims,
	}
}

func onBehalfOfDelegatedPermissions() []string {
	return []string{
		"dashboards.grafana.app/dashboards:get",
		"authz.grafana.app/userpermissions:get",
	}
}

func namespaceLabel(namespace string) string {
	if namespace == "" {
		return "cluster"
	}
	return namespace
}

type namedResource struct {
	name      string
	namespace string
}

func sliceSeq[T any](items []T) func(yield func(T) bool) {
	return func(yield func(T) bool) {
		for _, item := range items {
			if !yield(item) {
				return
			}
		}
	}
}

func authenticateAccessToken(t *testing.T, authenticator authn.Authenticator, accessToken, idToken string, useGRPC bool) types.AuthInfo {
	t.Helper()
	var provider authn.TokenProvider
	if useGRPC {
		pairs := []string{"X-Access-Token", accessToken}
		if idToken != "" {
			pairs = append(pairs, "X-Id-Token", idToken)
		}
		provider = authn.NewGRPCTokenProvider(metadata.Pairs(pairs...))
	} else {
		req := httptest.NewRequest(http.MethodGet, "http://example.test/apis/dashboards.grafana.app/dashboards/dash", nil)
		req.Header.Set("X-Access-Token", accessToken)
		if idToken != "" {
			req.Header.Set("X-Grafana-Id", idToken)
		}
		provider = authn.NewHTTPTokenProvider(req)
	}

	info, err := authenticator.Authenticate(context.Background(), provider)
	require.NoError(t, err)
	require.NotNil(t, info)
	return info
}

type wildcardTokenFixture struct {
	key  *ecdsa.PrivateKey
	keys authn.KeyRetriever
}

func newWildcardTokenFixture(t *testing.T) wildcardTokenFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key:       key.Public(),
			KeyID:     wildcardSigningKeyID,
			Algorithm: string(jose.ES256),
			Use:       "sig",
		}}})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)

	return wildcardTokenFixture{
		key:  key,
		keys: authn.NewKeyRetriever(authn.KeyRetrieverConfig{SigningKeysURL: server.URL}),
	}
}

func (f wildcardTokenFixture) signAccessToken(t *testing.T, claims authn.AccessTokenClaims) string {
	t.Helper()
	return f.sign(t, authn.TokenTypeAccess, claims, jwt.Claims{
		Subject:  "access-policy:cap",
		Audience: jwt.Audience{wildcardNamespaceAudience},
		Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(time.Now()),
	})
}

func (f wildcardTokenFixture) signIDToken(t *testing.T, subject string, claims authn.IDTokenClaims) string {
	t.Helper()
	return f.sign(t, authn.TokenTypeID, claims, jwt.Claims{
		Subject:  subject,
		Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(time.Now()),
	})
}

func (f wildcardTokenFixture) sign(t *testing.T, typ authn.TokenType, private any, registered jwt.Claims) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       f.key,
	}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{
			"kid": wildcardSigningKeyID,
			"typ": typ,
		},
	})
	require.NoError(t, err)

	token, err := jwt.Signed(signer).Claims(private).Claims(registered).Serialize()
	require.NoError(t, err)
	require.NotEmpty(t, token)
	return token
}

type recordingAuthz struct {
	checks              []*authzv1.CheckRequest
	lists               []*authzv1.ListRequest
	batches             []*authzv1.BatchCheckRequest
	userPermissions     []*authzv1.GetUserPermissionsRequest
	userPermissionCalls int
}

func newRecordingAuthzClient() (*ClientImpl, *recordingAuthz) {
	rec := &recordingAuthz{}
	return &ClientImpl{
		clientV1: rec,
		cache:    cache.NewLocalCache(cache.Config{}),
		tracer:   noop.NewTracerProvider().Tracer("wildcard-namespace-test"),
	}, rec
}

func (f *recordingAuthz) Check(_ context.Context, in *authzv1.CheckRequest, _ ...grpc.CallOption) (*authzv1.CheckResponse, error) {
	f.checks = append(f.checks, in)
	return &authzv1.CheckResponse{Allowed: true, Zookie: &authzv1.Zookie{Timestamp: time.Now().UnixMilli()}}, nil
}

func (f *recordingAuthz) List(_ context.Context, in *authzv1.ListRequest, _ ...grpc.CallOption) (*authzv1.ListResponse, error) {
	f.lists = append(f.lists, in)
	return &authzv1.ListResponse{All: true, Zookie: &authzv1.Zookie{Timestamp: time.Now().UnixMilli()}}, nil
}

func (f *recordingAuthz) BatchCheck(_ context.Context, in *authzv1.BatchCheckRequest, _ ...grpc.CallOption) (*authzv1.BatchCheckResponse, error) {
	f.batches = append(f.batches, in)
	results := make(map[string]*authzv1.BatchCheckResult, len(in.GetChecks()))
	for _, check := range in.GetChecks() {
		results[check.GetCorrelationId()] = &authzv1.BatchCheckResult{Allowed: true}
	}
	return &authzv1.BatchCheckResponse{Results: results}, nil
}

func (f *recordingAuthz) GetUserPermissions(_ context.Context, in *authzv1.GetUserPermissionsRequest, _ ...grpc.CallOption) (authzv1.AuthzService_GetUserPermissionsClient, error) {
	f.userPermissionCalls++
	f.userPermissions = append(f.userPermissions, in)
	return &recordingPermissionStream{permissions: []*authzv1.UserPermission{{
		Action: "dashboards:read",
		Scope:  "dashboards:*",
	}}}, nil
}

type recordingPermissionStream struct {
	grpc.ClientStream
	permissions []*authzv1.UserPermission
	sent        bool
}

func (s *recordingPermissionStream) Recv() (*authzv1.GetUserPermissionsResponse, error) {
	if s.sent {
		return nil, io.EOF
	}
	s.sent = true
	return &authzv1.GetUserPermissionsResponse{Permissions: s.permissions}, nil
}

func formatChecks(reqs []*authzv1.CheckRequest) string {
	out := ""
	for _, req := range reqs {
		out += req.GetSubject() + " in " + namespaceLabel(req.GetNamespace()) + "; "
	}
	return out
}

func formatLists(reqs []*authzv1.ListRequest) string {
	out := ""
	for _, req := range reqs {
		out += req.GetSubject() + " in " + namespaceLabel(req.GetNamespace()) + "; "
	}
	return out
}

func formatBatches(reqs []*authzv1.BatchCheckRequest) string {
	out := ""
	for _, req := range reqs {
		out += req.GetSubject() + " in " + namespaceLabel(req.GetNamespace()) + "; "
	}
	return out
}

func formatUserPermissions(reqs []*authzv1.GetUserPermissionsRequest) string {
	out := ""
	for _, req := range reqs {
		out += req.GetSubject() + " in " + namespaceLabel(req.GetNamespace()) + "; "
	}
	return out
}
