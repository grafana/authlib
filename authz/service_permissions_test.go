package authz

import (
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/grafana/authlib/authn"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"
)

func TestAllowedWildcardGroups(t *testing.T) {
	for _, group := range []string{"*.datasource.grafana.app", "*.ext.grafana.app", "*-app", "*.*.x.grafana.app"} {
		require.True(t, IsAllowedWildcardGroup(group), group)
	}
	for _, group := range []string{"*", "*.grafana.app", "*.x.grafana.app", "*.*.*.x.grafana.app", "inventory.*.x.grafana.app", "*.stacks-1.x.grafana.app"} {
		require.False(t, IsAllowedWildcardGroup(group), group)
	}
}

func TestRuntimeGroupPermissionBoundaries(t *testing.T) {
	const group = "inventory.stacks-1.x.grafana.app"
	for _, tc := range []struct {
		name, permission, group, resource, verb string
		allowed                                 bool
	}{
		{"exact group", group + ":get", group, "things", "get", true},
		{"exact group in another stack", group + ":get", "inventory.stacks-2.x.grafana.app", "things", "get", false},
		{"empty namespace segment", "*.*.x.grafana.app:*", "inventory..x.grafana.app", "things", "get", false},
		{"both segments empty", "*.*.x.grafana.app:*", "..x.grafana.app", "things", "get", false},
		{"suffix boundary", "*.*.x.grafana.app:*", "inventory.stacks-1x.grafana.app", "things", "get", false},
		{"suffix extension", "*.*.x.grafana.app:*", group + ".evil", "things", "get", false},
		{"other API family", "*.*.x.grafana.app:*", "dashboard.grafana.app", "things", "get", false},
		{"wrong resource", "*.*.x.grafana.app/things:get", group, "secrets", "get", false},
		{"wrong verb", "*.*.x.grafana.app/things:get", group, "things", "create", false},
		{"get permits list", "*.*.x.grafana.app/things:get", group, "things", "list", true},
		{"list does not permit get", "*.*.x.grafana.app/things:list", group, "things", "get", false},
		{"get does not imply watch", "*.*.x.grafana.app/things:get", group, "things", "watch", false},
		{"resource star stays literal", "*.*.x.grafana.app/*:get", group, "things", "get", false},
		{"partial namespace wildcard", "inventory.*.x.grafana.app:*", group, "things", "get", false},
		{"partial name wildcard", "*.stacks-1.x.grafana.app:*", group, "things", "get", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.allowed, hasPermissionInToken([]string{tc.permission}, tc.group, tc.resource, tc.verb))
		})
	}
}

// A new API-group wildcard must not bypass namespace checks, use a service's
// direct grant on behalf of a user, or replace the user's authorization check.
func TestRuntimeGroupAuthorization(t *testing.T) {
	const grant = "*.*.x.grafana.app/things:get"
	for _, tc := range []struct {
		name                 string
		namespace            string
		permissions          []string
		delegatedPermissions []string
		user                 bool
		userAllowed          bool
		allowed              bool
		wantUserCheck        bool
		wantNamespaceError   bool
	}{
		{name: "direct grant", namespace: "stacks-1", permissions: []string{grant}, allowed: true},
		{name: "direct grant across namespaces", namespace: "*", permissions: []string{grant}, allowed: true},
		{name: "another namespace", namespace: "stacks-2", permissions: []string{grant}, wantNamespaceError: true},
		{name: "missing namespace", permissions: []string{grant}, wantNamespaceError: true},
		{name: "delegated grant cannot authorize service", namespace: "stacks-1", delegatedPermissions: []string{grant}},
		{name: "direct grant cannot authorize user", namespace: "stacks-1", permissions: []string{grant}, user: true, userAllowed: true},
		{name: "delegated grant and user allowed", namespace: "stacks-1", delegatedPermissions: []string{grant}, user: true, userAllowed: true, allowed: true, wantUserCheck: true},
		{name: "delegated grant but user denied", namespace: "stacks-1", delegatedPermissions: []string{grant}, user: true, wantUserCheck: true},
		{name: "delegated grant in another namespace", namespace: "stacks-2", delegatedPermissions: []string{grant}, user: true, userAllowed: true, wantNamespaceError: true},
		{name: "unrelated delegated grant", namespace: "stacks-1", delegatedPermissions: []string{"*.ext.grafana.app:*"}, user: true, userAllowed: true},
	} {
		for _, method := range []string{"Check", "Compile", "BatchCheck"} {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				claims := authn.Claims[authn.AccessTokenClaims]{
					Claims: jwt.Claims{Subject: "router"},
					Rest: authn.AccessTokenClaims{
						Namespace: tc.namespace, Permissions: tc.permissions, DelegatedPermissions: tc.delegatedPermissions,
					},
				}
				if tc.user {
					claims.Rest.Actor = &authn.ActorClaims{Subject: "user:1", IDTokenClaims: authn.IDTokenClaims{Type: types.TypeUser}}
				}
				caller := authn.NewAccessTokenAuthInfo(claims)
				client, server := setupAccessClient()
				server.checkRes = &authzv1.CheckResponse{Allowed: tc.userAllowed}
				server.listRes = &authzv1.ListResponse{All: tc.userAllowed}
				const group = "inventory.stacks-1.x.grafana.app"
				var allowed bool
				var err error
				switch method {
				case "Check":
					var response types.CheckResponse
					response, err = client.Check(t.Context(), caller, types.CheckRequest{Namespace: "stacks-1", Group: group, Resource: "things", Verb: "get"}, "")
					allowed = response.Allowed
				case "Compile":
					var checker types.ItemChecker
					checker, _, err = client.Compile(t.Context(), caller, types.ListRequest{Namespace: "stacks-1", Group: group, Resource: "things", Verb: "get"})
					if err == nil {
						allowed = checker("thing-1", "")
					}
				case "BatchCheck":
					var response types.BatchCheckResponse
					response, err = client.BatchCheck(t.Context(), caller, types.BatchCheckRequest{
						Namespace: "stacks-1",
						Checks:    []types.BatchCheckItem{{CorrelationID: "runtime", Group: group, Resource: "things", Verb: "get"}},
					})
					allowed = response.Results["runtime"].Allowed
				}
				if tc.wantNamespaceError {
					require.ErrorIs(t, err, ErrNamespaceMismatch)
				} else {
					require.NoError(t, err)
				}
				require.Equal(t, tc.allowed, allowed)
				calls := len(server.checkReqs) + len(server.listReqs) + len(server.batchCheckReqs)
				if tc.wantUserCheck {
					require.Equal(t, 1, calls, "the user must still be authorized")
				} else {
					require.Zero(t, calls, "service denials and namespace mismatches must stop before user authorization")
				}
			})
		}
	}
}

// Compare the existing wildcard families with their pre-runtime-group behavior
// for arbitrary inputs, including malformed groups. The new family has a
// separate oracle based on its complete label structure.
func FuzzGroupMatches(f *testing.F) {
	for _, group := range []string{"", "prometheus.datasource.grafana.app", "test.ext.grafana.app", "grafana-example-app", "-app", "a.b.ext.grafana.app", "inventory.stacks-1.x.grafana.app", "inventory..x.grafana.app", ".stacks-1.x.grafana.app", "a.b.c.x.grafana.app", "x.grafana.app"} {
		f.Add(group)
	}
	f.Fuzz(func(t *testing.T, group string) {
		for _, pattern := range []string{"*.datasource.grafana.app", "*.ext.grafana.app", "*-app"} {
			prefix, ok := strings.CutSuffix(group, pattern[1:])
			want := ok && prefix != "" && !strings.Contains(prefix, ".")
			require.Equal(t, want, groupMatches(pattern, group), "pattern=%q group=%q", pattern, group)
		}
		labels := strings.Split(group, ".")
		wantRuntime := len(labels) == 5 && labels[0] != "" && labels[1] != "" && labels[2] == "x" && labels[3] == "grafana" && labels[4] == "app"
		require.Equal(t, wantRuntime, groupMatches("*.*.x.grafana.app", group), "group=%q", group)
		for _, pattern := range []string{"*", "*.grafana.app", "*.x.grafana.app", "*.*.*.x.grafana.app", "*.stacks-1.x.grafana.app"} {
			require.False(t, groupMatches(pattern, group), "pattern=%q group=%q", pattern, group)
		}
	})
}
