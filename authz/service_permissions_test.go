package authz

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/grafana/authlib/authn"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"
)

func TestServicePermissions_ParentFallbackLogsMigration(t *testing.T) {
	for _, mode := range []string{"direct", "delegated"} {
		t.Run(mode, func(t *testing.T) {
			logs := captureServicePermissionLogs(t)
			claims := authn.AccessTokenClaims{
				Namespace:       "stacks-12",
				ServiceIdentity: "query-service",
				Permissions:     []string{"*.datasource.grafana.app/datasources:create"},
			}
			wantSubject := "access-policy:query-service"
			wantInnermostService := "query-service"
			if mode == "delegated" {
				claims.DelegatedPermissions = claims.Permissions
				claims.Permissions = []string{"unrelated.grafana.app:*"}
				claims.Actor = &authn.ActorClaims{
					Subject:         "user:1",
					ServiceIdentity: "original-service",
					IDTokenClaims:   authn.IDTokenClaims{Type: types.TypeUser, Identifier: "1"},
				}
				wantSubject = "user:1"
				wantInnermostService = "original-service"
			}
			caller := authn.NewAccessTokenAuthInfo(authn.Claims[authn.AccessTokenClaims]{
				Claims: jwt.Claims{Subject: "access-policy:query-service"},
				Rest:   claims,
			})

			result := CheckServicePermissions(caller, "prometheus.datasource.grafana.app", "datasources", "query", "create")
			require.True(t, result.Allowed)
			require.Equal(t, mode == "direct", result.ServiceCall)
			require.Equal(t, []string{"*.datasource.grafana.app/datasources:create"}, result.Permissions)

			var event map[string]any
			require.NoError(t, json.Unmarshal(logs.Bytes(), &event))
			require.Contains(t, event, "time")
			delete(event, "time")
			require.Equal(t, map[string]any{
				"level":                      "INFO",
				"msg":                        "Subresource permission allowed by parent grant during migration",
				"event":                      "authz_subresource_parent_fallback",
				"mode":                       mode,
				"service_identity":           "query-service",
				"innermost_service_identity": wantInnermostService,
				"subject":                    wantSubject,
				"namespace":                  "stacks-12",
				"group":                      "prometheus.datasource.grafana.app",
				"resource":                   "datasources",
				"subresource":                "query",
				"verb":                       "create",
				"required_permission":        "prometheus.datasource.grafana.app/datasources/query:create",
			}, event)
		})
	}
}

func TestServicePermissions_OnlyParentFallbackLogsMigration(t *testing.T) {
	for _, tc := range []struct {
		name        string
		permission  string
		subresource string
		wantAllowed bool
	}{
		{
			name:        "explicit subresource grant",
			permission:  "folder.grafana.app/folders/status:patch",
			subresource: "status",
			wantAllowed: true,
		},
		{
			name:        "group-wide grant",
			permission:  "folder.grafana.app:*",
			subresource: "status",
			wantAllowed: true,
		},
		{
			name:        "parent request",
			permission:  "folder.grafana.app/folders:patch",
			wantAllowed: true,
		},
		{
			name:        "wrong parent verb",
			permission:  "folder.grafana.app/folders:get",
			subresource: "status",
		},
		{
			name:        "wrong parent resource",
			permission:  "folder.grafana.app/other:patch",
			subresource: "status",
		},
		{
			name:        "wrong parent group",
			permission:  "other.grafana.app/folders:patch",
			subresource: "status",
		},
		{
			name:        "sibling grant",
			permission:  "folder.grafana.app/folders/children:patch",
			subresource: "status",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureServicePermissionLogs(t)
			caller := subresourceCaller([]string{tc.permission}, false)
			result := CheckServicePermissions(caller, "folder.grafana.app", "folders", tc.subresource, "patch")
			require.Equal(t, tc.wantAllowed, result.Allowed)
			require.Empty(t, logs.String())
		})
	}
}

func captureServicePermissionLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

func TestServicePermissions_SubresourceGroupWildcards(t *testing.T) {
	caller := subresourceCaller([]string{"*.datasource.grafana.app/datasources/query:create"}, false)

	for _, tc := range []struct {
		name        string
		group       string
		wantAllowed bool
	}{
		{
			name:        "prometheus prefix",
			group:       "prometheus.datasource.grafana.app",
			wantAllowed: true,
		},
		{
			name:        "loki prefix",
			group:       "loki.datasource.grafana.app",
			wantAllowed: true,
		},
		{
			name:        "hyphenated plugin prefix",
			group:       "yesoreyeram-infinity-datasource.datasource.grafana.app",
			wantAllowed: true,
		},
		{
			name:        "missing prefix",
			group:       "datasource.grafana.app",
			wantAllowed: false,
		},
		{
			name:        "prefix contains a dot",
			group:       "bad.loki.datasource.grafana.app",
			wantAllowed: false,
		},
		{
			name:        "wrong suffix",
			group:       "loki.datasource.grafana.app.evil",
			wantAllowed: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := CheckServicePermissions(caller, tc.group, "datasources", "query", "create")
			require.Equal(t, tc.wantAllowed, result.Allowed)
		})
	}
}

func TestServicePermissions_SubresourceGrantDoesNotGrantParentOrSibling(t *testing.T) {
	caller := subresourceCaller([]string{"*.datasource.grafana.app/datasources/query:create"}, false)

	for _, tc := range []struct {
		name        string
		subresource string
		wantAllowed bool
	}{
		{
			name:        "query is explicitly granted",
			subresource: "query",
			wantAllowed: true,
		},
		{
			name:        "parent is not granted",
			subresource: "",
			wantAllowed: false,
		},
		{
			name:        "caching is not granted",
			subresource: "caching",
			wantAllowed: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := CheckServicePermissions(caller, "prometheus.datasource.grafana.app", "datasources", tc.subresource, "create")
			require.Equal(t, tc.wantAllowed, result.Allowed)
		})
	}
}

func TestServicePermissions_GetAllowsList(t *testing.T) {
	caller := subresourceCaller([]string{"dashboard.grafana.app/dashboards:get"}, false)

	t.Run("parent get grant allows parent list", func(t *testing.T) {
		result := CheckServicePermissions(caller, "dashboard.grafana.app", "dashboards", "", "list")
		require.True(t, result.Allowed)
	})

	t.Run("parent get grant allows subresource list during migration", func(t *testing.T) {
		result := CheckServicePermissions(caller, "dashboard.grafana.app", "dashboards", "annotations", "list")
		require.True(t, result.Allowed)
	})
}

func TestServicePermissions_LegacyActionVerbs(t *testing.T) {
	for _, delegated := range []bool{false, true} {
		caller := subresourceCaller([]string{"*.datasource.grafana.app/datasources:alert.rules.external:read"}, delegated)
		for _, verb := range []string{
			"alert.rules.external:read",
			"alert.rules.external:write",
			"read",
		} {
			result := CheckServicePermissions(caller, "prometheus.datasource.grafana.app", "datasources", "", verb)
			require.Equal(t, !delegated, result.ServiceCall)
			require.Equal(t, verb == "alert.rules.external:read", result.Allowed)
		}
		require.True(t, CheckServicePermissions(caller, "prometheus.datasource.grafana.app", "datasources", "query", "alert.rules.external:read").Allowed)
	}
}

func TestServicePermissions_LiteralVerbs(t *testing.T) {
	for _, verb := range []string{
		"get*",
		"get/extra",
	} {
		t.Run(verb, func(t *testing.T) {
			caller := subresourceCaller([]string{"group/resource:" + verb}, false)
			require.True(t, CheckServicePermissions(caller, "group", "resource", "", verb).Allowed)
			require.False(t, CheckServicePermissions(caller, "group", "resource", "", "get").Allowed)
			require.False(t, CheckServicePermissions(caller, "group", "resource", "extra", "get").Allowed)
		})
	}
}

func TestParseTokenPermission(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  TokenPermission
	}{
		{
			input: "dashboard.grafana.app:get",
			want: TokenPermission{
				Group: "dashboard.grafana.app",
				Verb:  "get",
			},
		},
		{
			input: "g/r:get/extra",
			want: TokenPermission{
				Group:    "g",
				Resource: "r",
				Verb:     "get/extra",
			},
		},
		{
			input: "g/r:g*",
			want: TokenPermission{
				Group:    "g",
				Resource: "r",
				Verb:     "g*",
			},
		},
		{
			input: "dashboard.grafana.app/dashboards:*",
			want: TokenPermission{
				Group:    "dashboard.grafana.app",
				Resource: "dashboards",
				Verb:     "*",
			},
		},
		{
			input: "*.datasource.grafana.app/datasources/query:create",
			want: TokenPermission{
				Group:       "*.datasource.grafana.app",
				Resource:    "datasources",
				Subresource: "query",
				Verb:        "create",
			},
		},
		{
			input: "*-app/settings:get",
			want: TokenPermission{
				Group:    "*-app",
				Resource: "settings",
				Verb:     "get",
			},
		},
		{
			input: "*.datasource.grafana.app/datasources:alert.rules.external:read",
			want: TokenPermission{
				Group:    "*.datasource.grafana.app",
				Resource: "datasources",
				Verb:     "alert.rules.external:read",
			},
		},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, ok := ParseTokenPermission(tc.input)
			require.True(t, ok)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestParseTokenPermission_Invalid(t *testing.T) {
	for _, input := range []string{
		"",
		":get",
		"g",
		"g:",
		"g/:get",
		"g//s:get",
		"g/r/:get",
		"g/r/s/extra:get",
		"g/*:get",
		"g/r/*:get",
		"g/r*:get",
		"*:get",
		"*.invalid:get",
	} {
		t.Run(input, func(t *testing.T) {
			got, ok := ParseTokenPermission(input)
			require.False(t, ok)
			require.Empty(t, got)
		})
	}
}

func TestServicePermissions_WhitespaceAndControlCharactersAreLiteral(t *testing.T) {
	for _, tc := range []struct {
		name       string
		permission string
	}{
		{
			name:       "group whitespace",
			permission: " group/resource/subresource:get",
		},
		{
			name:       "resource whitespace",
			permission: "group/ resource/subresource:get",
		},
		{
			name:       "subresource whitespace",
			permission: "group/resource/ subresource:get",
		},
		{
			name:       "verb newline",
			permission: "group/resource/subresource:get\n",
		},
		{
			name:       "verb control character",
			permission: "group/resource/subresource:\x00get",
		},
		{
			name:       "verb non-breaking space",
			permission: "group/resource/subresource:\u00a0get",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grant, ok := ParseTokenPermission(tc.permission)
			require.True(t, ok)
			caller := subresourceCaller([]string{tc.permission}, false)

			ordinaryRequest := CheckServicePermissions(caller, "group", "resource", "subresource", "get")
			require.False(t, ordinaryRequest.Allowed)

			literalRequest := CheckServicePermissions(caller, grant.Group, grant.Resource, grant.Subresource, grant.Verb)
			require.True(t, literalRequest.Allowed)
		})
	}
}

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
			require.Equal(t, tc.allowed, hasPermissionInToken([]string{tc.permission}, tc.group, tc.resource, "", tc.verb))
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
