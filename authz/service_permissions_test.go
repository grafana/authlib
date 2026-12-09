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
