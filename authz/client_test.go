package authz

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"

	"github.com/grafana/authlib/authn"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/cache"
	"github.com/grafana/authlib/types"
)

func TestHasPermissionInToken(t *testing.T) {
	tests := []struct {
		name             string
		tokenPermissions []string
		group            string
		resource         string
		verb             string
		want             bool
	}{
		{
			name:             "Permission matches group/resource",
			tokenPermissions: []string{"dashboard.grafana.app/dashboards:get"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "list",
			want:             true,
		},
		{
			name:             "Permission does not match verb",
			tokenPermissions: []string{"dashboard.grafana.app/dashboards:list"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "update",
			want:             false,
		},
		{
			name:             "Permission matches wildcard verb",
			tokenPermissions: []string{"dashboard.grafana.app/dashboards:*"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "get",
			want:             true,
		},
		{
			name:             "Invalid permission missing verb",
			tokenPermissions: []string{"dashboard.grafana.app/dashboards"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "list",
			want:             false,
		},
		{
			name:             "Permission on the wrong group",
			tokenPermissions: []string{"other-group.grafana.app/dashboards:get"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Permission on the wrong resource",
			tokenPermissions: []string{"dashboard.grafana.app/other-resource:get"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "list",
			want:             false,
		},
		{
			name:             "Permission without group are skipped",
			tokenPermissions: []string{":get"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Group level permission",
			tokenPermissions: []string{"dashboard.grafana.app:get"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "list",
			want:             true,
		},
		{
			name:             "Permission with extra parts does not match group/resource",
			tokenPermissions: []string{"dashboard.grafana.app/dashboards/extra:get"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Parts need an exact match",
			tokenPermissions: []string{"dashboard.grafana.app/dash:*"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Resource specific permission should not allow access to all resources",
			tokenPermissions: []string{"dashboard.grafana.app/dashboards/dashUID:get"},
			group:            "dashboard.grafana.app",
			resource:         "dashboards",
			verb:             "get",
			want:             false,
		},
		// Wildcard group matching: *.datasource.grafana.app matches any group that has that suffix and is longer
		{
			name:             "Wildcard group allows prometheus.datasource.grafana.app for datasources:get",
			tokenPermissions: []string{"*.datasource.grafana.app/datasources:*"},
			group:            "prometheus.datasource.grafana.app",
			resource:         "datasources",
			verb:             "get",
			want:             true,
		},
		{
			name:             "Wildcard group with explicit resource and verb matches",
			tokenPermissions: []string{"*.datasource.grafana.app/datasources:get"},
			group:            "tempo.datasource.grafana.app",
			resource:         "datasources",
			verb:             "get",
			want:             true,
		},
		{
			name:             "Wildcard group with explicit resource and verb does not match wrong verb",
			tokenPermissions: []string{"*.datasource.grafana.app/datasources:get"},
			group:            "tempo.datasource.grafana.app",
			resource:         "datasources",
			verb:             "update",
			want:             false,
		},
		{
			name:             "Wildcard group allows loki.datasource.grafana.app for datasources:list",
			tokenPermissions: []string{"*.datasource.grafana.app/datasources:*"},
			group:            "loki.datasource.grafana.app",
			resource:         "datasources",
			verb:             "list",
			want:             true,
		},
		{
			name:             "Wildcard group does not allow nested prefix (foo.loki.datasource.grafana.app)",
			tokenPermissions: []string{"*.datasource.grafana.app/datasources:*"},
			group:            "foo.loki.datasource.grafana.app",
			resource:         "datasources",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Wildcard group does not allow wrong suffix (dashboard.grafana.app)",
			tokenPermissions: []string{"*.datasource.grafana.app/datasources:*"},
			group:            "dashboard.grafana.app",
			resource:         "datasources",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Wildcard group does not allow request group equal to suffix (datasource.grafana.app)",
			tokenPermissions: []string{"*.datasource.grafana.app/datasources:*"},
			group:            "datasource.grafana.app",
			resource:         "datasources",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Non-allowlisted wildcard does not match (group/resource:verb)",
			tokenPermissions: []string{"*.grafana.app/datasources:get"},
			group:            "prometheus.datasource.grafana.app",
			resource:         "datasources",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Non-allowlisted wildcard does not match (group:verb)",
			tokenPermissions: []string{"*.grafana.app:get"},
			group:            "folder.grafana.app",
			resource:         "folders",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Non-allowlisted wildcard does not match (group/resource:*)",
			tokenPermissions: []string{"*.grafana.app/datasources:*"},
			group:            "prometheus.datasource.grafana.app",
			resource:         "datasources",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Non-allowlisted wildcard does not match (group:*)",
			tokenPermissions: []string{"*.grafana.app:*"},
			group:            "folder.grafana.app",
			resource:         "folders",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Exact match still works: folder.grafana.app/folders:* allows get",
			tokenPermissions: []string{"folder.grafana.app/folders:*"},
			group:            "folder.grafana.app",
			resource:         "folders",
			verb:             "get",
			want:             true,
		},
		{
			name:             "Wildcard group-only form allows prometheus.datasource.grafana.app for get",
			tokenPermissions: []string{"*.datasource.grafana.app:get"},
			group:            "prometheus.datasource.grafana.app",
			resource:         "datasources",
			verb:             "get",
			want:             true,
		},
		// Wildcard group matching: *-app matches any app plugin ID group
		{
			name:             "App plugin wildcard allows grafana-example-app",
			tokenPermissions: []string{"*-app:*"},
			group:            "grafana-example-app",
			resource:         "things",
			verb:             "get",
			want:             true,
		},
		{
			name:             "App plugin wildcard with explicit resource and verb matches",
			tokenPermissions: []string{"*-app/things:list"},
			group:            "example-app",
			resource:         "things",
			verb:             "list",
			want:             true,
		},
		{
			name:             "App plugin wildcard does not allow request group equal to suffix (-app)",
			tokenPermissions: []string{"*-app:*"},
			group:            "-app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		{
			name:             "App plugin wildcard does not allow dotted prefix (example.grafana-app)",
			tokenPermissions: []string{"*-app:*"},
			group:            "example.grafana-app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		{
			name:             "App plugin wildcard does not allow wrong suffix (example-app.grafana.app)",
			tokenPermissions: []string{"*-app:*"},
			group:            "example-app.grafana.app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Non-allowlisted suffix wildcard does not match (*app)",
			tokenPermissions: []string{"*app:*"},
			group:            "example-app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Non-allowlisted wildcard does not match a group named like it",
			tokenPermissions: []string{"*-plugin:*"},
			group:            "*-plugin",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Ext wildcard does not match app plugin ID",
			tokenPermissions: []string{"*.ext.grafana.app:*"},
			group:            "example-app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		// Wildcard group matching: *.*.x.grafana.app matches runtime groups, <name>.<namespace>.x.grafana.app
		{
			name:             "Runtime group wildcard allows inventory.stacks-1234.x.grafana.app",
			tokenPermissions: []string{"*.*.x.grafana.app:*"},
			group:            "inventory.stacks-1234.x.grafana.app",
			resource:         "things",
			verb:             "create",
			want:             true,
		},
		{
			name:             "Runtime group wildcard with explicit resource and verb matches",
			tokenPermissions: []string{"*.*.x.grafana.app/things:get"},
			group:            "inventory.default.x.grafana.app",
			resource:         "things",
			verb:             "list",
			want:             true,
		},
		{
			name:             "Runtime group wildcard does not allow a single segment (inventory.x.grafana.app)",
			tokenPermissions: []string{"*.*.x.grafana.app:*"},
			group:            "inventory.x.grafana.app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Runtime group wildcard does not allow three segments (a.inventory.stacks-1.x.grafana.app)",
			tokenPermissions: []string{"*.*.x.grafana.app:*"},
			group:            "a.inventory.stacks-1.x.grafana.app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Runtime group wildcard does not allow an empty segment (.stacks-1.x.grafana.app)",
			tokenPermissions: []string{"*.*.x.grafana.app:*"},
			group:            ".stacks-1.x.grafana.app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Runtime group wildcard does not allow request group equal to suffix (x.grafana.app)",
			tokenPermissions: []string{"*.*.x.grafana.app:*"},
			group:            "x.grafana.app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Runtime group wildcard does not match ext groups (inventory.stacks-1.ext.grafana.app)",
			tokenPermissions: []string{"*.*.x.grafana.app:*"},
			group:            "inventory.stacks-1.ext.grafana.app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
		{
			name:             "Single-segment wildcard is not allowlisted for x.grafana.app",
			tokenPermissions: []string{"*.x.grafana.app:*"},
			group:            "inventory.x.grafana.app",
			resource:         "things",
			verb:             "get",
			want:             false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hasPermissionInToken(tt.tokenPermissions, tt.group, tt.resource, "", tt.verb)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestClient_Check(t *testing.T) {
	tests := []struct {
		name     string
		caller   *authn.AuthInfo
		req      types.CheckRequest
		folder   string
		checkRes bool
		want     bool
		wantErr  bool
	}{
		{
			name: "No Action",
			req: types.CheckRequest{
				Namespace: "stacks-12",
			},
			wantErr: true,
		},
		{
			name:   "No Caller",
			caller: &authn.AuthInfo{},
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			wantErr: true,
		},
		{
			name: "Missing group",
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Resource:  "dashboards",
				Verb:      "list",
				Name:      "xxyy",
			},
			wantErr: true,
		},
		{
			name: "Missing resource (kind)",
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Verb:      "list",
				Name:      "xxyy",
			},
			wantErr: true,
		},
		{
			name: "Service does not have the action",
			caller: authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-12"},
			}),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			want: false,
		},
		{
			name: "Service has the action",
			caller: authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", Permissions: []string{"dashboards.grafana.app/dashboards:list"}},
			}),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			want: true,
		},
		{
			name: "Service has the action but with an extra part",
			caller: authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", Permissions: []string{"dashboards.grafana.app/dashboards/dashUID:get"}},
			}),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "get",
				Name:      "dashUID",
			},
			want: false,
		},
		{
			name: "Service has the action but in the wrong namespace",
			caller: authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-13", Permissions: []string{"dashboards.grafana.app/dashboards:list"}},
			}),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			want:    false,
			wantErr: true,
		},
		{
			name: "On behalf of, id token, service does not have the action",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12"},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
				},
			),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			want: false,
		},
		{
			name: "On behalf of, id token, service does have the action, but user not",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:list"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
				},
			),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			want: false,
		},
		{
			name: "On behalf of, id token, service and user have the action",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:list"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
				},
			),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			checkRes: true,
			want:     true,
		},
		{
			name: "On behalf of, id token, service has the action but with an extra part",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards/dashUID:list"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
				},
			),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
				Name:      "dashUID",
			},
			checkRes: true,
			want:     false,
		},
		{
			name: "Service with the permission acting on behalf of a second service",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", Permissions: []string{"dashboards.grafana.app:*"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "secondService"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12", Type: types.TypeAccessPolicy},
				},
			),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			want: true,
		},
		{
			name: "On behalf of, access token, service does not have the action",
			caller: authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-12"},
			}),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			want: false,
		},
		{
			name: "On behalf of, access token, service does have the action, but user not",
			caller: authn.NewAccessTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:list"}},
				},
			),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			want: false,
		},
		{
			name: "On behalf of, access token, service and user have the action",
			caller: authn.NewAccessTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest: authn.AccessTokenClaims{
						DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:list"},
						Namespace:            "stacks-12",
						Actor: &authn.ActorClaims{
							Subject: "user:1",
							IDTokenClaims: authn.IDTokenClaims{
								Type: types.TypeUser,
							},
						},
					},
				},
			),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			checkRes: true,
			want:     true,
		},
		{
			name: "On behalf of, access token, service has the action but with an extra part",
			caller: authn.NewAccessTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest: authn.AccessTokenClaims{
						Namespace:            "stacks-12",
						DelegatedPermissions: []string{"dashboards.grafana.app/dashboards/dashUID:list"},
						Actor: &authn.ActorClaims{
							Subject: "user:1",
						},
					},
				},
			),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
				Name:      "dashUID",
			},
			checkRes: true,
			want:     false,
		},
		{
			name: "On behalf of, access token, propagated to a second service",
			caller: authn.NewAccessTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest: authn.AccessTokenClaims{
						DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:list"},
						Namespace:            "stacks-12",
						Actor: &authn.ActorClaims{
							Subject: "secondService",
							Actor: &authn.ActorClaims{
								Subject: "user:1",
								IDTokenClaims: authn.IDTokenClaims{
									Type: types.TypeUser,
								},
							},
						},
					},
				},
			),
			req: types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "list",
			},
			checkRes: true,
			want:     true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, authz := setupAccessClient()
			authz.checkRes = &authzv1.CheckResponse{Allowed: tt.checkRes}

			got, err := client.Check(context.Background(), tt.caller, tt.req, tt.folder)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got.Allowed)
		})
	}
}

func TestClient_Check_OnPremFmt(t *testing.T) {
	client, authz := setupAccessClient()

	authz.checkRes = &authzv1.CheckResponse{Allowed: true}
	caller := authn.NewIDTokenAuthInfo(
		authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest: authn.AccessTokenClaims{
				Namespace:            "default",
				DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:list"}},
		},
		&authn.Claims[authn.IDTokenClaims]{
			Claims: jwt.Claims{Subject: "user:1"},
			Rest:   authn.IDTokenClaims{Namespace: "default"},
		},
	)

	req := types.CheckRequest{
		Namespace: "default",
		Group:     "dashboards.grafana.app",
		Resource:  "dashboards",
		Verb:      "list",
		Name:      "rrss",
	}

	got, err := client.Check(context.Background(), caller, req, "")
	require.NoError(t, err)
	require.True(t, got.Allowed)
}

func TestClient_Check_Cache(t *testing.T) {
	client, authz := setupAccessClient()
	authz.checkRes = &authzv1.CheckResponse{Allowed: true}

	caller := authn.NewIDTokenAuthInfo(
		authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:list"}},
		},
		&authn.Claims[authn.IDTokenClaims]{
			Claims: jwt.Claims{Subject: "user:1"},
			Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
		},
	)

	req := types.CheckRequest{
		Namespace: "stacks-12",
		Group:     "dashboards.grafana.app",
		Resource:  "dashboards",
		Verb:      "list",
		Name:      "rrss",
	}
	folder := ""

	// First call should populate the cache
	got, err := client.Check(context.Background(), caller, req, folder)
	require.NoError(t, err)
	require.True(t, got.Allowed)

	// Check that the cache was populated correctly
	ctrl, _, err := client.getCachedCheck(context.Background(), checkCacheKey("user:1", caller.GetGroups(), &req, folder))
	require.NoError(t, err)
	require.True(t, ctrl)

	// Change the response to make sure the cache is used
	authz.checkRes = &authzv1.CheckResponse{Allowed: false}

	// Second call should still be true as we hit the cache
	got, err = client.Check(context.Background(), caller, req, folder)
	require.NoError(t, err)
	require.True(t, got.Allowed)
}

func TestClient_Check_CacheKeyCollision(t *testing.T) {
	client, authz := setupAccessClient()
	authz.checkRes = &authzv1.CheckResponse{Allowed: true}

	caller := authn.NewIDTokenAuthInfo(
		authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards/status:get", "dashboards.grafana.app/dashboards/name-status:get"}},
		},
		&authn.Claims[authn.IDTokenClaims]{
			Claims: jwt.Claims{Subject: "user:1"},
			Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
		},
	)

	first := types.CheckRequest{
		Namespace:   "stacks-12",
		Group:       "dashboards.grafana.app",
		Resource:    "dashboards",
		Verb:        "get",
		Name:        "resource-name",
		Subresource: "status",
	}
	second := first
	second.Name = "resource"
	second.Subresource = "name-status"

	got, err := client.Check(context.Background(), caller, first, "")
	require.NoError(t, err)
	require.True(t, got.Allowed)

	authz.checkRes = &authzv1.CheckResponse{Allowed: false}
	got, err = client.Check(context.Background(), caller, second, "")
	require.NoError(t, err)
	require.False(t, got.Allowed)
	require.Len(t, authz.checkReqs, 2)
}

func TestAuthorizationCacheKeys(t *testing.T) {
	checkOne := &types.CheckRequest{
		Namespace:   "stacks-12",
		Group:       "dashboards.grafana.app",
		Resource:    "dashboards",
		Verb:        "get",
		Name:        "resource-name",
		Subresource: "status",
	}
	checkTwo := *checkOne
	checkTwo.Name = "resource"
	checkTwo.Subresource = "name-status"

	require.NotEqual(t,
		checkCacheKey("user:1", []string{"team-a"}, checkOne, ""),
		checkCacheKey("user:1", []string{"team-a"}, &checkTwo, ""),
	)
	require.Equal(t,
		checkCacheKey("user:1", []string{"team-a", "team-b"}, checkOne, ""),
		checkCacheKey("user:1", []string{"team-b", "team-a"}, checkOne, ""),
	)
	require.Equal(t,
		checkCacheKey("user:1", []string{"team-a"}, checkOne, ""),
		checkCacheKey("user:1", []string{"team-a"}, checkOne, ""),
	)

	listOne := &types.ListRequest{
		Namespace:   "stacks-12",
		Group:       "dashboards.grafana.app",
		Resource:    "dashboards-view",
		Verb:        "get",
		Subresource: "status",
	}
	listTwo := *listOne
	listTwo.Resource = "dashboards"
	listTwo.Verb = "view-get"

	require.NotEqual(t,
		itemCheckerCacheKey("user:1", []string{"team-a"}, listOne),
		itemCheckerCacheKey("user:1", []string{"team-a"}, &listTwo),
	)
}

func TestClient_Check_SkipCache(t *testing.T) {
	client, authz := setupAccessClient()
	authz.checkRes = &authzv1.CheckResponse{Allowed: true}

	caller := authn.NewIDTokenAuthInfo(
		authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:list"}},
		},
		&authn.Claims[authn.IDTokenClaims]{
			Claims: jwt.Claims{Subject: "user:1"},
			Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
		},
	)

	req := types.CheckRequest{
		Namespace: "stacks-12",
		Group:     "dashboards.grafana.app",
		Resource:  "dashboards",
		Verb:      "list",
		Name:      "rrss",
	}
	folder := ""

	// First call should populate the cache
	got, err := client.Check(context.Background(), caller, req, folder)
	require.NoError(t, err)
	require.True(t, got.Allowed)

	// Change the response to make sure cache would return different result
	authz.checkRes = &authzv1.CheckResponse{Allowed: false}

	// Second call without SkipCache should still be true (from cache)
	got, err = client.Check(context.Background(), caller, req, folder)
	require.NoError(t, err)
	require.True(t, got.Allowed)

	// Third call WITH SkipCache should be false (bypasses cache)
	req.SkipCache = true
	got, err = client.Check(context.Background(), caller, req, folder)
	require.NoError(t, err)
	require.False(t, got.Allowed)
}

func TestClient_Check_Zookie(t *testing.T) {
	client, authz := setupAccessClient()

	expectedTimestamp := time.Now().Add(-5 * time.Minute).UnixMilli()
	authz.checkRes = &authzv1.CheckResponse{
		Allowed: true,
		Zookie:  &authzv1.Zookie{Timestamp: expectedTimestamp},
	}

	caller := authn.NewIDTokenAuthInfo(
		authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:list"}},
		},
		&authn.Claims[authn.IDTokenClaims]{
			Claims: jwt.Claims{Subject: "user:1"},
			Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
		},
	)

	req := types.CheckRequest{
		Namespace: "stacks-12",
		Group:     "dashboards.grafana.app",
		Resource:  "dashboards",
		Verb:      "list",
	}

	got, err := client.Check(context.Background(), caller, req, "")
	require.NoError(t, err)
	require.True(t, got.Allowed)
	require.NotNil(t, got.Zookie)

	// Verify the zookie has the correct timestamp
	// The zookie should be fresher than a time before expectedTimestamp
	require.True(t, got.Zookie.IsFresherThan(time.UnixMilli(expectedTimestamp-1000)))
	// The zookie should NOT be fresher than a time after expectedTimestamp
	require.False(t, got.Zookie.IsFresherThan(time.UnixMilli(expectedTimestamp+1000)))
}

func TestClient_Check_PropagatesTeams(t *testing.T) {
	tests := []struct {
		name      string
		caller    *authn.AuthInfo
		wantTeams []string
	}{
		{
			name:      "ID token groups",
			caller:    newTeamsCaller([]string{"team-a", "team-b"}),
			wantTeams: []string{"team-a", "team-b"},
		},
		{
			name:      "access token actor groups",
			caller:    newActorTeamsCaller([]string{"actor-team"}),
			wantTeams: []string{"actor-team"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, authz := setupAccessClient()
			authz.checkRes = &authzv1.CheckResponse{Allowed: true}

			req := types.CheckRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "get",
				Name:      "dash1",
			}

			got, err := client.Check(context.Background(), tt.caller, req, "folder1")
			require.NoError(t, err)
			require.True(t, got.Allowed)
			require.Len(t, authz.checkReqs, 1)
			require.Equal(t, "user:1", authz.checkReqs[0].Subject)
			require.Equal(t, tt.wantTeams, authz.checkReqs[0].Teams)
		})
	}
}

func TestClient_Check_CacheIncludesTeams(t *testing.T) {
	client, authz := setupAccessClient()
	authz.checkRes = &authzv1.CheckResponse{Allowed: true}

	req := types.CheckRequest{
		Namespace: "stacks-12",
		Group:     "dashboards.grafana.app",
		Resource:  "dashboards",
		Verb:      "get",
		Name:      "dash1",
	}

	got, err := client.Check(context.Background(), newTeamsCaller([]string{"team-a"}), req, "")
	require.NoError(t, err)
	require.True(t, got.Allowed)

	authz.checkRes = &authzv1.CheckResponse{Allowed: false}

	got, err = client.Check(context.Background(), newTeamsCaller([]string{"team-b"}), req, "")
	require.NoError(t, err)
	require.False(t, got.Allowed)
	require.Len(t, authz.checkReqs, 2)
	require.Equal(t, []string{"team-a"}, authz.checkReqs[0].Teams)
	require.Equal(t, []string{"team-b"}, authz.checkReqs[1].Teams)
}

func TestClient_Compile_Cache(t *testing.T) {
	client, authz := setupAccessClient()

	now := time.Now()

	// User has the action on dash1 and fold1
	authz.listRes = &authzv1.ListResponse{
		All:     false,
		Items:   []string{"dash1"},
		Folders: []string{"fold1"},
		Zookie: &authzv1.Zookie{
			Timestamp: now.UnixMilli(),
		},
	}

	caller := authn.NewIDTokenAuthInfo(
		authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"}},
		},
		&authn.Claims[authn.IDTokenClaims]{
			Claims: jwt.Claims{Subject: "user:1"},
			Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
		},
	)

	req := types.ListRequest{
		Namespace: "stacks-12",
		Group:     "dashboards.grafana.app",
		Resource:  "dashboards",
		Verb:      "get",
	}

	// First call should populate the cache
	check, zookie, err := client.Compile(context.Background(), caller, req)
	require.NoError(t, err)
	require.NotNil(t, check)

	// Check the zookie is correct
	require.NotNil(t, zookie)
	require.True(t, zookie.IsFresherThan(now.Add(-time.Minute)))

	// Check that the cache was populated correctly
	ctrl, err := client.getCachedItemChecker(context.Background(), itemCheckerCacheKey("user:1", caller.GetGroups(), &req))
	require.NoError(t, err)
	require.False(t, ctrl.All)
	require.True(t, ctrl.Items["dash1"])
	require.True(t, ctrl.Folders["fold1"])

	// Change the response to make sure the cache is used
	authz.listRes = &authzv1.ListResponse{}

	// Second call should still be true as we hit the cache
	check, _, err = client.Compile(context.Background(), caller, req)
	require.NoError(t, err)
	require.NotNil(t, check)
	require.True(t, check("dash1", "fold1"))
}

func TestClient_Compile(t *testing.T) {
	type check struct {
		namespace string
		item      string
		folder    string
	}
	tests := []struct {
		name    string
		caller  *authn.AuthInfo
		listReq types.ListRequest
		listRes *authzv1.ListResponse
		wantErr bool
		wantRes map[check]bool
	}{
		{
			name: "Invalid types.ListRequest",
			listReq: types.ListRequest{
				Group:    "dashboards.grafana.app",
				Resource: "dashboards",
				Verb:     "",
			},
			wantErr: true,
		},
		{
			name:   "Invalid Caller",
			caller: &authn.AuthInfo{},
			listReq: types.ListRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "get",
			},
			wantErr: true,
		},
		{
			name: "Caller Namespace Mismatch",
			caller: authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-13"},
			}),
			listReq: types.ListRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "get",
			},
			wantErr: true,
		},
		{
			name: "Service has the action",
			caller: authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", Permissions: []string{"dashboards.grafana.app/dashboards:get"}},
			}),
			listReq: types.ListRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "get",
			},
			wantRes: map[check]bool{
				{"stacks-12", "dash1", "fold1"}: true,
				{"stacks-12", "dash2", "fold2"}: true,
			},
		},
		{
			name: "Service does not have the action",
			caller: authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-12"},
			}),
			listReq: types.ListRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "get",
			},
			wantRes: map[check]bool{
				{"stacks-12", "dash1", "fold1"}: false,
			},
		},
		{
			name: "User has the action",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12", Type: types.TypeUser},
				},
			),
			listReq: types.ListRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "get",
			},
			listRes: &authzv1.ListResponse{All: true},
			wantRes: map[check]bool{
				{"stacks-12", "dash1", "fold1"}: true,
				{"stacks-12", "dash2", "fold2"}: true,
			},
		},
		{
			name: "User has the action but service does not",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12"},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12", Type: types.TypeUser},
				},
			),
			listReq: types.ListRequest{Namespace: "stacks-12", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get"},
			listRes: &authzv1.ListResponse{All: true},
			wantRes: map[check]bool{
				{"stacks-12", "dash1", "fold1"}: false,
				{"stacks-12", "dash2", "fold2"}: false,
				{"stacks-13", "dash2", "fold2"}: false,
			},
		},
		{
			name: "User does not have the action",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12", Type: types.TypeUser},
				},
			),
			listReq: types.ListRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "get",
			},
			listRes: &authzv1.ListResponse{},
			wantRes: map[check]bool{
				{"stacks-12", "dash1", "fold1"}: false,
			},
		},
		{
			name: "User has the action on two resources",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12", Type: types.TypeUser},
				},
			),
			listReq: types.ListRequest{
				Namespace: "stacks-12",
				Group:     "dashboards.grafana.app",
				Resource:  "dashboards",
				Verb:      "get",
			},
			listRes: &authzv1.ListResponse{Items: []string{"dash1"}, Folders: []string{"fold2"}},
			wantRes: map[check]bool{
				{"stacks-12", "dash1", "fold1"}: true,
				{"stacks-12", "dash2", "fold2"}: true,
				{"stacks-12", "dash2", "fold3"}: false,
			},
		},
		{
			name: "User can't list k6 resources",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"folders.grafana.app/folders:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12", Type: types.TypeUser},
				},
			),
			listReq: types.ListRequest{
				Namespace: "stacks-12",
				Group:     "folders.grafana.app",
				Resource:  "folders",
				Verb:      "get",
			},
			listRes: &authzv1.ListResponse{Items: []string{"app-k6", "app-k6-child", "another-folder"}},
			wantRes: map[check]bool{
				{"stacks-12", k6FolderUID, ""}:             false,
				{"stacks-12", "k6-app-child", k6FolderUID}: false,
				{"stacks-12", "another-folder", ""}:        true,
			},
		},
		{
			name: "Service account can list k6 resources",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"folders.grafana.app/folders:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "service-account:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12", Type: types.TypeServiceAccount},
				},
			),
			listReq: types.ListRequest{
				Namespace: "stacks-12",
				Group:     "folders.grafana.app",
				Resource:  "folders",
				Verb:      "get",
			},
			listRes: &authzv1.ListResponse{Items: []string{"app-k6", "app-k6-child", "another-folder"}},
			wantRes: map[check]bool{
				{"stacks-12", k6FolderUID, ""}:                               false,
				{"stacks-12", "k6-appauthn/auth_info.go-child", k6FolderUID}: false,
				{"stacks-12", "another-folder", ""}:                          true,
			},
		},
		{
			name: "Access policy with wildcard namespace can list in all namespaces",
			caller: authn.NewAccessTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest: authn.AccessTokenClaims{
						Namespace: "*", Permissions: []string{"folders.grafana.app/folders:get"}},
				},
			),
			listReq: types.ListRequest{
				Group:    "folders.grafana.app",
				Resource: "folders",
				Verb:     "get",
			},
			listRes: &authzv1.ListResponse{Items: []string{"app-k6", "app-k6-child", "another-folder"}},
			wantRes: map[check]bool{
				{"stacks-1", "stack-1", "folder-1"}: true,
				{"stacks-2", "stack2", "folder-2"}:  true,
			},
		},
		{
			name: "User cannot list accross namespaces",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest: authn.AccessTokenClaims{
						Namespace: "*", Permissions: []string{"folders.grafana.app/folders:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{},
					Rest: authn.IDTokenClaims{
						Type:      types.TypeUser,
						Namespace: "stacks-1",
					},
				},
			),
			listReq: types.ListRequest{
				Group:    "folders.grafana.app",
				Resource: "folders",
				Verb:     "get",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, authz := setupAccessClient()
			authz.listRes = tt.listRes

			gotFunc, _, err := client.Compile(context.Background(), tt.caller, tt.listReq)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, gotFunc)
			for check, want := range tt.wantRes {
				got := gotFunc(check.item, check.folder)
				require.Equal(t, want, got)
			}
		})
	}
}

func TestClient_Compile_Zookie(t *testing.T) {
	client, authz := setupAccessClient()

	caller := authn.NewIDTokenAuthInfo(
		authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest:   authn.AccessTokenClaims{Namespace: "*", DelegatedPermissions: []string{"dashboard.grafana.app/dashboards:get"}}},
		&authn.Claims[authn.IDTokenClaims]{
			Claims: jwt.Claims{Subject: "user:1"},
			Rest:   authn.IDTokenClaims{Type: types.TypeUser, Namespace: "stacks-1"},
		},
	)

	req := types.ListRequest{
		Namespace: "stacks-1",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
		Verb:      "get",
		SkipCache: true,
	}

	t.Run("Recover when list response has no timestamp", func(t *testing.T) {
		authz.listRes = &authzv1.ListResponse{
			Items:   []string{"dash1"},
			Folders: []string{"folder1"},
			Zookie:  nil, // No timestamp provided
		}

		_, zookie, err := client.Compile(context.Background(), caller, req)
		require.NoError(t, err)
		require.NotNil(t, zookie)
		require.True(t, zookie.IsFresherThan(time.Now().Add(-time.Minute)))
	})

	t.Run("Should account for the list response timestamp", func(t *testing.T) {
		authz.listRes = &authzv1.ListResponse{
			Items:   []string{"dash1"},
			Folders: []string{"folder1"},
			Zookie: &authzv1.Zookie{
				Timestamp: time.Now().Add(-time.Hour).UnixMilli(), // Permissions are 1 hour old
			},
		}

		_, zookie, err := client.Compile(context.Background(), caller, req)
		require.NoError(t, err)
		require.NotNil(t, zookie)
		require.False(t, zookie.IsFresherThan(time.Now().Add(-30*time.Minute)))
		require.True(t, zookie.IsFresherThan(time.Now().Add(-2*time.Hour)))
	})
}

func TestClient_Compile_PropagatesTeams(t *testing.T) {
	client, authz := setupAccessClient()
	authz.listRes = &authzv1.ListResponse{All: true}

	req := types.ListRequest{
		Namespace: "stacks-12",
		Group:     "dashboards.grafana.app",
		Resource:  "dashboards",
		Verb:      "get",
	}

	checker, _, err := client.Compile(context.Background(), newTeamsCaller([]string{"team-a", "team-b"}), req)
	require.NoError(t, err)
	require.NotNil(t, checker)
	require.Len(t, authz.listReqs, 1)
	require.Equal(t, "user:1", authz.listReqs[0].Subject)
	require.Equal(t, []string{"team-a", "team-b"}, authz.listReqs[0].Teams)
}

func TestClient_Compile_CacheIncludesTeams(t *testing.T) {
	client, authz := setupAccessClient()
	authz.listRes = &authzv1.ListResponse{Items: []string{"dash1"}}

	req := types.ListRequest{
		Namespace: "stacks-12",
		Group:     "dashboards.grafana.app",
		Resource:  "dashboards",
		Verb:      "get",
	}

	checker, _, err := client.Compile(context.Background(), newTeamsCaller([]string{"team-a"}), req)
	require.NoError(t, err)
	require.True(t, checker("dash1", ""))

	authz.listRes = &authzv1.ListResponse{Items: []string{"dash2"}}

	checker, _, err = client.Compile(context.Background(), newTeamsCaller([]string{"team-b"}), req)
	require.NoError(t, err)
	require.False(t, checker("dash1", ""))
	require.True(t, checker("dash2", ""))
	require.Len(t, authz.listReqs, 2)
	require.Equal(t, []string{"team-a"}, authz.listReqs[0].Teams)
	require.Equal(t, []string{"team-b"}, authz.listReqs[1].Teams)
}

func TestBatchCheckRequest_Validate(t *testing.T) {
	tests := []struct {
		name    string
		req     types.BatchCheckRequest
		wantErr error
	}{
		{
			name:    "Empty checks is valid",
			req:     types.BatchCheckRequest{Namespace: "stacks-12", Checks: []types.BatchCheckItem{}},
			wantErr: nil,
		},
		{
			name: "Valid request with one check",
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get"},
				},
			},
			wantErr: nil,
		},
		{
			name: "Valid request with exactly 50 checks",
			req: func() types.BatchCheckRequest {
				checks := make([]types.BatchCheckItem, 50)
				for i := range 50 {
					checks[i] = types.BatchCheckItem{
						CorrelationID: fmt.Sprintf("id-%d", i),
						Group:         "dashboards.grafana.app",
						Resource:      "dashboards",
						Verb:          "get",
					}
				}
				return types.BatchCheckRequest{Namespace: "stacks-12", Checks: checks}
			}(),
			wantErr: nil,
		},
		{
			name: "Too many checks (501)",
			req: func() types.BatchCheckRequest {
				checks := make([]types.BatchCheckItem, 501)
				for i := range 501 {
					checks[i] = types.BatchCheckItem{
						CorrelationID: fmt.Sprintf("id-%d", i),
						Group:         "dashboards.grafana.app",
						Resource:      "dashboards",
						Verb:          "get",
					}
				}
				return types.BatchCheckRequest{Namespace: "stacks-12", Checks: checks}
			}(),
			wantErr: types.ErrTooManyChecks,
		},
		{
			name: "Empty correlation ID",
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get"},
				},
			},
			wantErr: types.ErrEmptyCorrelationID,
		},
		{
			name: "Duplicate correlation IDs",
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "same-id", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get"},
					{CorrelationID: "same-id", Group: "folders.grafana.app", Resource: "folders", Verb: "list"},
				},
			},
			wantErr: types.ErrDuplicateCorrelationID,
		},
		{
			name: "Missing group",
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "1", Group: "", Resource: "dashboards", Verb: "get"},
				},
			},
			wantErr: types.ErrMissingRequestGroup,
		},
		{
			name: "Missing resource",
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "1", Group: "dashboards.grafana.app", Resource: "", Verb: "get"},
				},
			},
			wantErr: types.ErrMissingRequestResource,
		},
		{
			name: "Missing verb",
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: ""},
				},
			},
			wantErr: types.ErrMissingRequestVerb,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestClient_BatchCheck(t *testing.T) {
	tests := []struct {
		name          string
		caller        *authn.AuthInfo
		req           types.BatchCheckRequest
		batchCheckRes *authzv1.BatchCheckResponse
		wantErr       bool
		wantRes       map[string]bool // correlation ID -> allowed
	}{
		{
			name: "Empty request returns empty results",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
				},
			),
			req:     types.BatchCheckRequest{Namespace: "stacks-12", Checks: []types.BatchCheckItem{}},
			wantErr: false,
			wantRes: map[string]bool{},
		},
		{
			name:   "No caller returns error",
			caller: &authn.AuthInfo{},
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get"},
				},
			},
			wantErr: true,
		},
		{
			name: "Validation error - missing verb",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
				},
			),
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: ""},
				},
			},
			wantErr: true,
		},
		{
			name: "Single check - allowed",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
				},
			),
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "check-1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get", Name: "dash1"},
				},
			},
			batchCheckRes: &authzv1.BatchCheckResponse{
				Results: map[string]*authzv1.BatchCheckResult{"check-1": {Allowed: true}},
			},
			wantErr: false,
			wantRes: map[string]bool{"check-1": true},
		},
		{
			name: "Single check - denied",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
				},
			),
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "check-1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get", Name: "dash1"},
				},
			},
			batchCheckRes: &authzv1.BatchCheckResponse{
				Results: map[string]*authzv1.BatchCheckResult{"check-1": {Allowed: false}},
			},
			wantErr: false,
			wantRes: map[string]bool{"check-1": false},
		},
		{
			name: "Multiple checks across different resources",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get", "folders.grafana.app/folders:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
				},
			),
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "dash-check", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get", Name: "dash1"},
					{CorrelationID: "folder-check", Group: "folders.grafana.app", Resource: "folders", Verb: "get", Name: "folder1"},
				},
			},
			batchCheckRes: &authzv1.BatchCheckResponse{
				Results: map[string]*authzv1.BatchCheckResult{
					"dash-check":   {Allowed: true},
					"folder-check": {Allowed: true},
				},
			},
			wantErr: false,
			wantRes: map[string]bool{"dash-check": true, "folder-check": true},
		},
		{
			name: "Mixed results - some allowed, some denied",
			caller: authn.NewIDTokenAuthInfo(
				authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "service"},
					Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get", "folders.grafana.app/folders:get"}},
				},
				&authn.Claims[authn.IDTokenClaims]{
					Claims: jwt.Claims{Subject: "user:1"},
					Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
				},
			),
			req: types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{
					{CorrelationID: "check-1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get"},
					{CorrelationID: "check-2", Group: "folders.grafana.app", Resource: "folders", Verb: "get"},
				},
			},
			batchCheckRes: &authzv1.BatchCheckResponse{
				Results: map[string]*authzv1.BatchCheckResult{
					"check-1": {Allowed: true},
					"check-2": {Allowed: false},
				},
			},
			wantErr: false,
			wantRes: map[string]bool{"check-1": true, "check-2": false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, authz := setupAccessClient()
			authz.batchCheckRes = tt.batchCheckRes

			resp, err := client.BatchCheck(context.Background(), tt.caller, tt.req)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Len(t, resp.Results, len(tt.wantRes))

			for corrID, wantAllowed := range tt.wantRes {
				result, exists := resp.Results[corrID]
				require.True(t, exists, "expected result for correlation ID %s", corrID)
				require.Equal(t, wantAllowed, result.Allowed, "unexpected allowed value for %s", corrID)
			}
		})
	}
}

func TestClient_BatchCheck_ServicePermissions(t *testing.T) {
	t.Run("Service call with permission - should not call AuthZ service", func(t *testing.T) {
		client, authz := setupAccessClient()

		// Service (access policy) has the permission
		caller := authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", Permissions: []string{"dashboards.grafana.app/dashboards:get"}},
		})

		req := types.BatchCheckRequest{
			Namespace: "stacks-12",
			Checks: []types.BatchCheckItem{
				{CorrelationID: "check-1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get", Name: "dash1"},
			},
		}

		resp, err := client.BatchCheck(context.Background(), caller, req)
		require.NoError(t, err)
		require.Len(t, resp.Results, 1)
		require.True(t, resp.Results["check-1"].Allowed)
		// AuthZ service should NOT have been called
		require.False(t, authz.batchCheckCalled, "AuthZ service should not be called for service calls")
	})

	t.Run("Service call without permission - should not call AuthZ service", func(t *testing.T) {
		client, authz := setupAccessClient()

		// Service (access policy) does NOT have the permission
		caller := authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", Permissions: []string{"other.grafana.app/other:get"}},
		})

		req := types.BatchCheckRequest{
			Namespace: "stacks-12",
			Checks: []types.BatchCheckItem{
				{CorrelationID: "check-1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get", Name: "dash1"},
			},
		}

		resp, err := client.BatchCheck(context.Background(), caller, req)
		require.NoError(t, err)
		require.Len(t, resp.Results, 1)
		require.False(t, resp.Results["check-1"].Allowed)
		// AuthZ service should NOT have been called
		require.False(t, authz.batchCheckCalled, "AuthZ service should not be called for service calls")
	})

	t.Run("OBO call - service without delegated permission should deny without calling AuthZ", func(t *testing.T) {
		client, authz := setupAccessClient()

		// Service does NOT have delegated permission for dashboards
		caller := authn.NewIDTokenAuthInfo(
			authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"other.grafana.app/other:get"}},
			},
			&authn.Claims[authn.IDTokenClaims]{
				Claims: jwt.Claims{Subject: "user:1"},
				Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
			},
		)

		req := types.BatchCheckRequest{
			Namespace: "stacks-12",
			Checks: []types.BatchCheckItem{
				{CorrelationID: "check-1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get", Name: "dash1"},
			},
		}

		resp, err := client.BatchCheck(context.Background(), caller, req)
		require.NoError(t, err)
		require.Len(t, resp.Results, 1)
		require.False(t, resp.Results["check-1"].Allowed)
		// AuthZ service should NOT have been called since service lacks delegated permission
		require.False(t, authz.batchCheckCalled, "AuthZ service should not be called when service lacks delegated permission")
	})

	t.Run("OBO call - mixed delegated permissions", func(t *testing.T) {
		client, authz := setupAccessClient()

		// Service has delegated permission for dashboards but NOT for folders
		caller := authn.NewIDTokenAuthInfo(
			authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"}},
			},
			&authn.Claims[authn.IDTokenClaims]{
				Claims: jwt.Claims{Subject: "user:1"},
				Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
			},
		)

		// Set up AuthZ response for the dashboard check only
		authz.batchCheckRes = &authzv1.BatchCheckResponse{
			Results: map[string]*authzv1.BatchCheckResult{
				"dash-check":   {Allowed: true},
				"folder-check": {Allowed: true},
			},
		}

		req := types.BatchCheckRequest{
			Namespace: "stacks-12",
			Checks: []types.BatchCheckItem{
				{CorrelationID: "dash-check", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get", Name: "dash1"},
				{CorrelationID: "folder-check", Group: "folders.grafana.app", Resource: "folders", Verb: "get", Name: "folder1"},
			},
		}

		resp, err := client.BatchCheck(context.Background(), caller, req)
		require.NoError(t, err)
		require.Len(t, resp.Results, 2)
		// Dashboard check should be allowed (service has delegated permission, AuthZ returned allowed)
		require.True(t, resp.Results["dash-check"].Allowed)
		// Folder check should be denied (service lacks delegated permission)
		require.False(t, resp.Results["folder-check"].Allowed)
		// AuthZ service should have been called with only the dashboard check
		require.True(t, authz.batchCheckCalled)
		require.Len(t, authz.batchCheckReqs[0].Checks, 1)
		require.Equal(t, "dash-check", authz.batchCheckReqs[0].Checks[0].CorrelationId)
	})

	t.Run("OBO call - service allowed for both, user allowed only for dashboards", func(t *testing.T) {
		client, authz := setupAccessClient()

		// Service has delegated permission for BOTH dashboards and folders
		caller := authn.NewIDTokenAuthInfo(
			authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "service"},
				Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get", "folders.grafana.app/folders:get"}},
			},
			&authn.Claims[authn.IDTokenClaims]{
				Claims: jwt.Claims{Subject: "user:1"},
				Rest:   authn.IDTokenClaims{Namespace: "stacks-12"},
			},
		)

		// AuthZ returns: user allowed for dashboards, denied for folders
		authz.batchCheckRes = &authzv1.BatchCheckResponse{
			Results: map[string]*authzv1.BatchCheckResult{
				"dash-check":   {Allowed: true},
				"folder-check": {Allowed: false},
			},
		}

		req := types.BatchCheckRequest{
			Namespace: "stacks-12",
			Checks: []types.BatchCheckItem{
				{CorrelationID: "dash-check", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get", Name: "dash1"},
				{CorrelationID: "folder-check", Group: "folders.grafana.app", Resource: "folders", Verb: "get", Name: "folder1"},
			},
		}

		resp, err := client.BatchCheck(context.Background(), caller, req)
		require.NoError(t, err)
		require.Len(t, resp.Results, 2)
		// Dashboard check should be allowed (service has delegated permission, user has permission)
		require.True(t, resp.Results["dash-check"].Allowed)
		// Folder check should be denied (service has delegated permission, but user lacks permission)
		require.False(t, resp.Results["folder-check"].Allowed)
		// AuthZ service should have been called with both checks
		require.True(t, authz.batchCheckCalled)
		require.Len(t, authz.batchCheckReqs[0].Checks, 2)
	})

	t.Run("Service call with multiple checks - all resolved without AuthZ", func(t *testing.T) {
		client, authz := setupAccessClient()

		// Service has permission for dashboards but NOT for folders
		caller := authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest:   authn.AccessTokenClaims{Namespace: "stacks-12", Permissions: []string{"dashboards.grafana.app/dashboards:get"}},
		})

		req := types.BatchCheckRequest{
			Namespace: "stacks-12",
			Checks: []types.BatchCheckItem{
				{CorrelationID: "dash-check", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get", Name: "dash1"},
				{CorrelationID: "folder-check", Group: "folders.grafana.app", Resource: "folders", Verb: "get", Name: "folder1"},
			},
		}

		resp, err := client.BatchCheck(context.Background(), caller, req)
		require.NoError(t, err)
		require.Len(t, resp.Results, 2)
		// Dashboard check should be allowed (service has permission)
		require.True(t, resp.Results["dash-check"].Allowed)
		// Folder check should be denied (service lacks permission)
		require.False(t, resp.Results["folder-check"].Allowed)
		// AuthZ service should NOT have been called
		require.False(t, authz.batchCheckCalled, "AuthZ service should not be called for service calls")
	})
}

func TestClient_BatchCheck_PropagatesTeams(t *testing.T) {
	client, authz := setupAccessClient()
	authz.batchCheckRes = &authzv1.BatchCheckResponse{
		Results: map[string]*authzv1.BatchCheckResult{
			"check-1": {Allowed: true},
		},
	}

	req := types.BatchCheckRequest{
		Namespace: "stacks-12",
		Checks: []types.BatchCheckItem{
			{CorrelationID: "check-1", Group: "dashboards.grafana.app", Resource: "dashboards", Verb: "get", Name: "dash1"},
		},
	}

	resp, err := client.BatchCheck(context.Background(), newTeamsCaller([]string{"team-a", "team-b"}), req)
	require.NoError(t, err)
	require.True(t, resp.Results["check-1"].Allowed)
	require.Len(t, authz.batchCheckReqs, 1)
	require.Equal(t, "user:1", authz.batchCheckReqs[0].Subject)
	require.Equal(t, []string{"team-a", "team-b"}, authz.batchCheckReqs[0].Teams)
}

func newTeamsCaller(teams []string) *authn.AuthInfo {
	return authn.NewIDTokenAuthInfo(
		authn.Claims[authn.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "service"},
			Rest: authn.AccessTokenClaims{
				Namespace:            "stacks-12",
				DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"},
			},
		},
		&authn.Claims[authn.IDTokenClaims]{
			Claims: jwt.Claims{Subject: "user:1"},
			Rest: authn.IDTokenClaims{
				Identifier: "1",
				Type:       types.TypeUser,
				Namespace:  "stacks-12",
				Groups:     teams,
			},
		},
	)
}

func newActorTeamsCaller(teams []string) *authn.AuthInfo {
	return authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
		Claims: jwt.Claims{Subject: "service"},
		Rest: authn.AccessTokenClaims{
			Namespace:            "stacks-12",
			DelegatedPermissions: []string{"dashboards.grafana.app/dashboards:get"},
			Actor: &authn.ActorClaims{
				Subject: "user:1",
				IDTokenClaims: authn.IDTokenClaims{
					Identifier: "1",
					Type:       types.TypeUser,
					Namespace:  "stacks-12",
					Groups:     teams,
				},
			},
		},
	})
}

func setupAccessClient() (*ClientImpl, *FakeAuthzServiceClient) {
	fakeClient := &FakeAuthzServiceClient{}
	return &ClientImpl{
		clientV1: fakeClient,
		cache:    cache.NewLocalCache(cache.Config{}),
		tracer:   noop.NewTracerProvider().Tracer("noopTracer"),
	}, fakeClient
}

type FakeAuthzServiceClient struct {
	checkRes         *authzv1.CheckResponse
	checkReqs        []*authzv1.CheckRequest
	listRes          *authzv1.ListResponse
	listReqs         []*authzv1.ListRequest
	batchCheckRes    *authzv1.BatchCheckResponse
	batchCheckErr    error
	batchCheckCalled bool
	batchCheckReqs   []*authzv1.BatchCheckRequest
}

func (f *FakeAuthzServiceClient) Check(ctx context.Context, in *authzv1.CheckRequest, opts ...grpc.CallOption) (*authzv1.CheckResponse, error) {
	f.checkReqs = append(f.checkReqs, in)
	return f.checkRes, nil
}

func (f *FakeAuthzServiceClient) List(ctx context.Context, in *authzv1.ListRequest, opts ...grpc.CallOption) (*authzv1.ListResponse, error) {
	f.listReqs = append(f.listReqs, in)
	return f.listRes, nil
}

func (f *FakeAuthzServiceClient) BatchCheck(ctx context.Context, in *authzv1.BatchCheckRequest, opts ...grpc.CallOption) (*authzv1.BatchCheckResponse, error) {
	f.batchCheckCalled = true
	f.batchCheckReqs = append(f.batchCheckReqs, in)
	if f.batchCheckErr != nil {
		return nil, f.batchCheckErr
	}
	if f.batchCheckRes != nil {
		return f.batchCheckRes, nil
	}
	// Default: build response from checkRes for each item in the request
	results := make(map[string]*authzv1.BatchCheckResult, len(in.Checks))
	for _, check := range in.Checks {
		allowed := false
		if f.checkRes != nil {
			allowed = f.checkRes.Allowed
		}
		results[check.CorrelationId] = &authzv1.BatchCheckResult{Allowed: allowed}
	}
	return &authzv1.BatchCheckResponse{
		Results: results,
	}, nil
}

func subresourceCaller(permissions []string, delegated bool) *authn.AuthInfo {
	claims := authn.AccessTokenClaims{Namespace: "stacks-12", Permissions: permissions}
	if delegated {
		claims.Actor = &authn.ActorClaims{Subject: "user:1", IDTokenClaims: authn.IDTokenClaims{Type: types.TypeUser, Identifier: "1"}}
		claims.Permissions = []string{"unrelated.grafana.app:*"}
		claims.DelegatedPermissions = permissions
	}
	return authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{Claims: jwt.Claims{Subject: "service"}, Rest: claims})
}

func TestClient_SubresourcePermissions(t *testing.T) {
	const parent = "dashboard.grafana.app/dashboards:get"
	const subresource = "dashboard.grafana.app/dashboards/annotations:get"
	for _, tc := range []struct {
		name        string
		permissions []string
		want        bool
	}{
		{
			name:        "parent fallback during migration",
			permissions: []string{parent},
			want:        true,
		},
		{
			name:        "exact subresource",
			permissions: []string{subresource},
			want:        true,
		},
		{
			name:        "sibling subresource",
			permissions: []string{"dashboard.grafana.app/dashboards/status:get"},
			want:        false,
		},
		{
			name:        "combined",
			permissions: []string{parent, subresource},
			want:        true,
		},
		{
			name:        "group-wide",
			permissions: []string{"dashboard.grafana.app:get"},
			want:        true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := setupAccessClient()
			caller := subresourceCaller(tc.permissions, false)
			result, err := client.Check(t.Context(), caller, types.CheckRequest{
				Namespace: "stacks-12", Group: "dashboard.grafana.app", Resource: "dashboards",
				Subresource: "annotations", Verb: "get", Name: "item",
			}, "")
			require.NoError(t, err)
			require.Equal(t, tc.want, result.Allowed)

			checker, _, err := client.Compile(t.Context(), caller, types.ListRequest{
				Namespace: "stacks-12", Group: "dashboard.grafana.app", Resource: "dashboards",
				Subresource: "annotations", Verb: "list",
			})
			require.NoError(t, err)
			require.Equal(t, tc.want, checker("item", ""))
			require.Empty(t, server.checkReqs)
			require.Empty(t, server.listReqs)
		})
	}
}

func TestClient_DelegatedSubresourcePermissions(t *testing.T) {
	for _, tc := range []struct {
		name        string
		permission  string
		userAllowed bool
		wantAllowed bool
		wantCalls   int
	}{
		{
			name:        "token denies",
			permission:  "dashboard.grafana.app/dashboards/status:get",
			userAllowed: true,
			wantAllowed: false,
			wantCalls:   0,
		},
		{
			name:        "parent fallback and user allow",
			permission:  "dashboard.grafana.app/dashboards:get",
			userAllowed: true,
			wantAllowed: true,
			wantCalls:   1,
		},
		{
			name:        "parent fallback still checks user",
			permission:  "dashboard.grafana.app/dashboards:get",
			userAllowed: false,
			wantAllowed: false,
			wantCalls:   1,
		},
		{
			name:        "user denies",
			permission:  "dashboard.grafana.app/dashboards/annotations:get",
			userAllowed: false,
			wantAllowed: false,
			wantCalls:   1,
		},
		{
			name:        "both allow",
			permission:  "dashboard.grafana.app/dashboards/annotations:get",
			userAllowed: true,
			wantAllowed: true,
			wantCalls:   1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := setupAccessClient()
			server.checkRes = &authzv1.CheckResponse{Allowed: tc.userAllowed}
			caller := subresourceCaller([]string{tc.permission}, true)
			result, err := client.Check(t.Context(), caller, types.CheckRequest{
				Namespace: "stacks-12", Group: "dashboard.grafana.app", Resource: "dashboards",
				Subresource: "annotations", Verb: "get", Name: "item",
			}, "")
			require.NoError(t, err)
			require.Equal(t, tc.wantAllowed, result.Allowed)
			require.Len(t, server.checkReqs, tc.wantCalls)
			if tc.wantCalls > 0 {
				require.Equal(t, "annotations", server.checkReqs[0].Subresource)
			}
		})
	}
}

func TestClient_BatchCheckParentFallback(t *testing.T) {
	for _, mode := range []string{"direct", "delegated"} {
		t.Run(mode, func(t *testing.T) {
			client, server := setupAccessClient()
			server.checkRes = &authzv1.CheckResponse{Allowed: false}
			caller := subresourceCaller([]string{"dashboard.grafana.app/dashboards:get"}, mode == "delegated")
			result, err := client.BatchCheck(t.Context(), caller, types.BatchCheckRequest{
				Namespace: "stacks-12",
				Checks: []types.BatchCheckItem{{
					CorrelationID: "one",
					Group:         "dashboard.grafana.app",
					Resource:      "dashboards",
					Subresource:   "annotations",
					Verb:          "get",
					Name:          "item",
				}},
			})
			require.NoError(t, err)
			if mode == "direct" {
				require.True(t, result.Results["one"].Allowed)
				require.Empty(t, server.batchCheckReqs)
			} else {
				require.False(t, result.Results["one"].Allowed)
				require.Len(t, server.batchCheckReqs, 1)
				require.Equal(t, "annotations", server.batchCheckReqs[0].Checks[0].Subresource)
			}
		})
	}
}

func TestClient_BatchCheckSeparatesSubresourcePermissions(t *testing.T) {
	parent := types.BatchCheckItem{CorrelationID: "parent", Group: "dashboard.grafana.app", Resource: "dashboards", Verb: "get"}
	subresource := types.BatchCheckItem{CorrelationID: "subresource", Group: parent.Group, Resource: parent.Resource, Subresource: "annotations", Verb: "get"}
	sibling := types.BatchCheckItem{CorrelationID: "sibling", Group: parent.Group, Resource: parent.Resource, Subresource: "status", Verb: "get"}
	for _, tc := range []struct {
		name   string
		checks []types.BatchCheckItem
	}{
		{
			name:   "parent first",
			checks: []types.BatchCheckItem{parent, subresource, sibling},
		},
		{
			name:   "subresource first",
			checks: []types.BatchCheckItem{subresource, sibling, parent},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := setupAccessClient()
			caller := subresourceCaller([]string{"dashboard.grafana.app/dashboards/annotations:get"}, false)
			result, err := client.BatchCheck(t.Context(), caller, types.BatchCheckRequest{
				Namespace: "stacks-12", Checks: tc.checks,
			})
			require.NoError(t, err)
			require.Equal(t, map[string]types.BatchCheckResult{
				"parent":      {Allowed: false},
				"subresource": {Allowed: true},
				"sibling":     {Allowed: false},
			}, result.Results)
			require.Empty(t, server.batchCheckReqs)
		})
	}
}

func TestClient_SubresourceNamespaceIsolation(t *testing.T) {
	for _, delegated := range []bool{false, true} {
		client, server := setupAccessClient()
		caller := subresourceCaller([]string{"dashboard.grafana.app:*"}, delegated)
		req := types.CheckRequest{Namespace: "stacks-99", Group: "dashboard.grafana.app", Resource: "dashboards", Subresource: "annotations", Verb: "get"}
		result, err := client.Check(context.Background(), caller, req, "")
		require.Error(t, err)
		require.False(t, result.Allowed)
		_, _, err = client.Compile(context.Background(), caller, types.ListRequest{Namespace: req.Namespace, Group: req.Group, Resource: req.Resource, Subresource: req.Subresource, Verb: req.Verb})
		require.Error(t, err)
		_, err = client.BatchCheck(context.Background(), caller, types.BatchCheckRequest{Namespace: req.Namespace, Checks: []types.BatchCheckItem{{CorrelationID: "one", Group: req.Group, Resource: req.Resource, Subresource: req.Subresource, Verb: req.Verb}}})
		require.Error(t, err)
		require.Empty(t, server.checkReqs)
		require.Empty(t, server.listReqs)
		require.Empty(t, server.batchCheckReqs)
	}
}
