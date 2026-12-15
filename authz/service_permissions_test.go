package authz

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/grafana/authlib/authn"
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
