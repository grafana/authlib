package authz

import (
	"testing"

	"github.com/stretchr/testify/require"
)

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

func TestServicePermissions_GetAllowsListForSameTarget(t *testing.T) {
	caller := subresourceCaller([]string{"dashboard.grafana.app/dashboards:get"}, false)

	t.Run("parent get grant allows parent list", func(t *testing.T) {
		result := CheckServicePermissions(caller, "dashboard.grafana.app", "dashboards", "", "list")
		require.True(t, result.Allowed)
	})

	t.Run("parent get grant does not allow subresource list", func(t *testing.T) {
		result := CheckServicePermissions(caller, "dashboard.grafana.app", "dashboards", "annotations", "list")
		require.False(t, result.Allowed)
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
		require.False(t, CheckServicePermissions(caller, "prometheus.datasource.grafana.app", "datasources", "query", "alert.rules.external:read").Allowed)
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
