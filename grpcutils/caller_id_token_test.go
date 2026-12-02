package grpcutils

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/grafana/authlib/authn"
	"github.com/grafana/authlib/authz"
	"github.com/grafana/authlib/types"
)

const (
	serviceSubject = "access-policy:caller-service"
	callerUser     = "caller-supplied"
	selectedUser   = "service-selected"
	idTokenHeader  = "x-id-token"
	keptHeader     = "x-header-one"
	keptValue      = "kept"

	delegatedGroup = "dashboard.grafana.app"
	delegatedRes   = "dashboards"
	ownGroup       = "folder.grafana.app"
	ownRes         = "folders"
	verbGet        = "get"
)

// TestServiceCallDoesNotAuthenticateCallerIDToken locks the service-call
// boundary: a caller-supplied ID token already on the outgoing context must
// not be sent with the service access token, and the peer must authenticate
// the service rather than that ID token's user.
//
// The assertions describe the fixed behavior. They fail while the client
// interceptor still forwards the caller-supplied header.
func TestServiceCallDoesNotAuthenticateCallerIDToken(t *testing.T) {
	signer := newTestSigner(t)
	callerToken := signer.idToken(t, callerUser, "stacks-1")
	selectedToken := signer.idToken(t, selectedUser, "stacks-1")

	copied := func(token string) func(context.Context) context.Context {
		return func(ctx context.Context) context.Context {
			incoming := metadata.NewIncomingContext(ctx, metadata.Pairs(
				idTokenHeader, token,
				keptHeader, keptValue,
			))
			md, ok := metadata.FromIncomingContext(incoming)
			require.True(t, ok)
			return metadata.NewOutgoingContext(ctx, md)
		}
	}

	cases := []struct {
		name            string
		namespace       string
		extractor       func(context.Context) (string, error)
		selected        string
		outgoing        func(context.Context) context.Context
		keepHeader      bool
		wantUID         string
		wantType        types.IdentityType
		wantServiceCall bool
		wantDelegated   bool
		wantOwn         bool
		wantHeaderCount int
	}{
		{
			name:            "no_extractor_copied_metadata_wildcard_namespace",
			namespace:       "*",
			outgoing:        copied(callerToken),
			keepHeader:      true,
			wantUID:         serviceSubject,
			wantType:        types.TypeAccessPolicy,
			wantServiceCall: true,
			wantDelegated:   false,
			wantOwn:         true,
		},
		{
			name:            "no_extractor_copied_metadata_same_namespace",
			namespace:       "stacks-1",
			outgoing:        copied(callerToken),
			keepHeader:      true,
			wantUID:         serviceSubject,
			wantType:        types.TypeAccessPolicy,
			wantServiceCall: true,
			wantDelegated:   false,
			wantOwn:         true,
		},
		{
			name:            "empty_extractor_copied_metadata",
			namespace:       "*",
			extractor:       func(context.Context) (string, error) { return "", nil },
			outgoing:        copied(callerToken),
			keepHeader:      true,
			wantUID:         serviceSubject,
			wantType:        types.TypeAccessPolicy,
			wantServiceCall: true,
			wantDelegated:   false,
			wantOwn:         true,
		},
		{
			name:      "empty_extractor_appended_metadata",
			namespace: "*",
			extractor: func(context.Context) (string, error) { return "", nil },
			outgoing: func(ctx context.Context) context.Context {
				return metadata.AppendToOutgoingContext(ctx,
					idTokenHeader, callerToken,
					keptHeader, keptValue,
				)
			},
			keepHeader:      true,
			wantUID:         serviceSubject,
			wantType:        types.TypeAccessPolicy,
			wantServiceCall: true,
			wantDelegated:   false,
			wantOwn:         true,
		},
		{
			name:      "no_extractor_noncanonical_header",
			namespace: "*",
			outgoing: func(ctx context.Context) context.Context {
				return metadata.NewOutgoingContext(ctx, metadata.MD{
					"X-Id-Token": {callerToken},
					keptHeader:   {keptValue},
				})
			},
			keepHeader:      true,
			wantUID:         serviceSubject,
			wantType:        types.TypeAccessPolicy,
			wantServiceCall: true,
			wantDelegated:   false,
			wantOwn:         true,
		},
		{
			name:      "no_extractor_repeated_header",
			namespace: "*",
			outgoing: func(ctx context.Context) context.Context {
				return metadata.NewOutgoingContext(ctx, metadata.MD{
					idTokenHeader: {callerToken, callerToken},
					keptHeader:    {keptValue},
				})
			},
			keepHeader:      true,
			wantUID:         serviceSubject,
			wantType:        types.TypeAccessPolicy,
			wantServiceCall: true,
			wantDelegated:   false,
			wantOwn:         true,
		},
		{
			name:      "extractor_replaces_caller_header",
			namespace: "*",
			extractor: func(ctx context.Context) (string, error) {
				token, _ := ctx.Value(selectedIDTokenKey{}).(string)
				return token, nil
			},
			selected:        selectedToken,
			outgoing:        copied(callerToken),
			keepHeader:      true,
			wantUID:         types.NewTypeID(types.TypeUser, selectedUser),
			wantType:        types.TypeUser,
			wantServiceCall: false,
			wantDelegated:   true,
			wantOwn:         false,
			wantHeaderCount: 1,
		},
		{
			name:      "incoming_metadata_without_outgoing_copy",
			namespace: "*",
			outgoing: func(ctx context.Context) context.Context {
				return metadata.NewIncomingContext(ctx, metadata.Pairs(
					idTokenHeader, callerToken,
					keptHeader, keptValue,
				))
			},
			wantUID:         serviceSubject,
			wantType:        types.TypeAccessPolicy,
			wantServiceCall: true,
			wantDelegated:   false,
			wantOwn:         true,
		},
	}

	for _, tc := range cases {
		for _, stream := range []bool{false, true} {
			name := tc.name + "/unary"
			if stream {
				name = tc.name + "/stream"
			}
			t.Run(name, func(t *testing.T) {
				access := signer.accessToken(t, tc.namespace)
				opts := []authn.GrpcClientInterceptorOption{
					authn.WithClientInterceptorNamespace(tc.namespace),
					authn.WithClientInterceptorAudience([]string{"peer"}),
				}
				if tc.extractor != nil {
					opts = append(opts, authn.WithClientInterceptorIDTokenExtractor(tc.extractor))
				}
				interceptor := authn.NewGrpcClientInterceptor(authn.NewStaticTokenExchanger(access), opts...)

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if tc.selected != "" {
					ctx = context.WithValue(ctx, selectedIDTokenKey{}, tc.selected)
				}
				ctx = tc.outgoing(ctx)

				obs := callPeer(t, ctx, interceptor, signer.keys(), stream)

				assert.Equal(t, tc.wantType, obs.info.GetIdentityType())
				assert.Equal(t, tc.wantUID, obs.info.GetUID())
				assert.Equal(t, tc.wantUID, obs.info.GetSubject())
				if tc.wantType == types.TypeAccessPolicy && obs.info.GetIDToken() != "" {
					t.Error("authenticated identity still carries an id token")
				}

				delegated := authz.CheckServicePermissions(obs.info, delegatedGroup, delegatedRes, verbGet)
				assert.Equal(t, tc.wantServiceCall, delegated.ServiceCall)
				assert.Equal(t, tc.wantDelegated, delegated.Allowed)

				own := authz.CheckServicePermissions(obs.info, ownGroup, ownRes, verbGet)
				assert.Equal(t, tc.wantServiceCall, own.ServiceCall)
				assert.Equal(t, tc.wantOwn, own.Allowed)

				if n := len(obs.md.Get(idTokenHeader)); n != tc.wantHeaderCount {
					t.Fatalf("id token metadata values = %d, want %d", n, tc.wantHeaderCount)
				}
				if tc.keepHeader {
					require.Equal(t, []string{keptValue}, obs.md.Get(keptHeader))
				}
			})
		}
	}
}

type selectedIDTokenKey struct{}

type observedCall struct {
	info types.AuthInfo
	md   metadata.MD
}

func callPeer(t *testing.T, ctx context.Context, interceptor *authn.GrpcClientInterceptor, keys authn.KeyRetriever, stream bool) observedCall {
	t.Helper()

	authenticate := NewAuthenticatorInterceptor(
		authn.NewDefaultAuthenticator(
			authn.NewAccessTokenVerifier(authn.VerifierConfig{}, keys),
			authn.NewIDTokenVerifier(authn.VerifierConfig{}, keys),
		),
		noop.NewTracerProvider().Tracer("grpcutils.test"),
	)

	observed := make(chan observedCall, 1)
	record := func(ctx context.Context) (context.Context, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Internal, "peer received no metadata")
		}
		next, err := authenticate(ctx)
		if err != nil {
			return nil, err
		}
		info, ok := types.AuthInfoFrom(next)
		if !ok {
			return nil, status.Error(codes.Internal, "peer authenticator did not store auth info")
		}
		observed <- observedCall{info: info, md: md.Copy()}
		return next, nil
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(
		grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			ctx, err := record(ctx)
			if err != nil {
				return nil, err
			}
			return handler(ctx, req)
		}),
		grpc.ChainStreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			ctx, err := record(ss.Context())
			if err != nil {
				return err
			}
			return handler(srv, &contextStream{ServerStream: ss, ctx: ctx})
		}),
	)
	healthServer := health.NewServer()
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(server, healthServer)
	go func() {
		_ = server.Serve(lis)
	}()
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient(
		"passthrough:///"+lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(interceptor.UnaryClientInterceptor),
		grpc.WithStreamInterceptor(interceptor.StreamClientInterceptor),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	client := healthpb.NewHealthClient(conn)
	if stream {
		watch, err := client.Watch(ctx, &healthpb.HealthCheckRequest{})
		require.NoError(t, err)
		_, err = watch.Recv()
		require.NoError(t, err)
	} else {
		_, err = client.Check(ctx, &healthpb.HealthCheckRequest{})
		require.NoError(t, err)
	}

	select {
	case got := <-observed:
		return got
	case <-ctx.Done():
		t.Fatal("timed out waiting for the peer to authenticate the call")
		return observedCall{}
	}
}

type contextStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *contextStream) Context() context.Context { return s.ctx }

type testSigner struct {
	key          *ecdsa.PrivateKey
	keyID        string
	keyRetriever authn.KeyRetriever
}

func (s testSigner) keys() authn.KeyRetriever { return s.keyRetriever }

func newTestSigner(t *testing.T) testSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	const keyID = "test-key"
	return testSigner{
		key:   key,
		keyID: keyID,
		keyRetriever: staticKeyRetriever{key: &jose.JSONWebKey{
			Key:       key.Public(),
			KeyID:     keyID,
			Algorithm: string(jose.ES256),
			Use:       "sig",
		}},
	}
}

func (s testSigner) accessToken(t *testing.T, namespace string) string {
	t.Helper()
	return s.sign(t, authn.TokenTypeAccess, serviceSubject, authn.AccessTokenClaims{
		Namespace:            namespace,
		Permissions:          []string{ownGroup + "/" + ownRes + ":" + verbGet},
		DelegatedPermissions: []string{delegatedGroup + "/" + delegatedRes + ":" + verbGet},
		ServiceIdentity:      "caller-service",
	})
}

func (s testSigner) idToken(t *testing.T, identifier, namespace string) string {
	t.Helper()
	return s.sign(t, authn.TokenTypeID, types.NewTypeID(types.TypeUser, identifier), authn.IDTokenClaims{
		Identifier: identifier,
		Type:       types.TypeUser,
		Namespace:  namespace,
	})
}

func (s testSigner) sign(t *testing.T, typ authn.TokenType, subject string, claims any) string {
	t.Helper()
	signingKey := jose.SigningKey{Algorithm: jose.ES256, Key: s.key}
	opts := (&jose.SignerOptions{}).
		WithHeader(jose.HeaderKey("kid"), s.keyID).
		WithHeader("typ", typ)
	signer, err := jose.NewSigner(signingKey, opts)
	require.NoError(t, err)

	token, err := jwt.Signed(signer).
		Claims(claims).
		Claims(jwt.Claims{
			Subject: subject,
			Expiry:  jwt.NewNumericDate(time.Now().Add(time.Hour)),
		}).
		Serialize()
	require.NoError(t, err)
	return token
}

type staticKeyRetriever struct {
	key *jose.JSONWebKey
}

func (s staticKeyRetriever) Get(_ context.Context, keyID string) (*jose.JSONWebKey, error) {
	if s.key == nil || keyID != s.key.KeyID {
		return nil, authn.ErrInvalidSigningKey
	}
	return s.key, nil
}
