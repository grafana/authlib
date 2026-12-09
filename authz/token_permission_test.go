package authz

import (
	"testing"

	"github.com/stretchr/testify/require"
)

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
		" g/r:get",
		"g/r:get\n",
		"g/r:\x00get",
		"g/r:\u00a0get",
	} {
		t.Run(input, func(t *testing.T) {
			got, ok := ParseTokenPermission(input)
			require.False(t, ok)
			require.Empty(t, got)
		})
	}
}
