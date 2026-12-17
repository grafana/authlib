package authn

import (
	"testing"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/grafana/authlib/types"
	"github.com/stretchr/testify/assert"
)

func TestAuthInfo_NewAccessTokenAuthInfo(t *testing.T) {
	t.Run("without identity actor", func(t *testing.T) {
		at := Claims[AccessTokenClaims]{}
		authInfo := NewAccessTokenAuthInfo(at)
		var nilClaims *Claims[IDTokenClaims]
		assert.Equal(t, nilClaims, authInfo.id)
	})

	t.Run("with identity actor", func(t *testing.T) {
		at := Claims[AccessTokenClaims]{
			Rest: AccessTokenClaims{
				Actor: &ActorClaims{
					Subject: "user-subject",
					IDTokenClaims: IDTokenClaims{
						Type: types.TypeUser,
					},
				},
			},
		}

		authInfo := NewAccessTokenAuthInfo(at)
		assert.Equal(t, "user-subject", authInfo.id.Subject)
	})

	t.Run("with render actor", func(t *testing.T) {
		at := Claims[AccessTokenClaims]{
			Claims: jwt.Claims{Subject: "access-policy:signer"},
			Rest: AccessTokenClaims{
				Permissions:          []string{"dashboard.grafana.app/dashboards:*"},
				DelegatedPermissions: []string{"dashboard.grafana.app/dashboards:get"},
				Actor: &ActorClaims{
					Subject: "render:0",
					IDTokenClaims: IDTokenClaims{
						Identifier: "0",
						Type:       types.TypeRenderService,
						Role:       "Admin",
					},
				},
			},
		}

		authInfo := NewAccessTokenAuthInfo(at)
		assert.Equal(t, types.TypeRenderService, authInfo.GetIdentityType())
		assert.Equal(t, "render:0", authInfo.GetSubject())
		assert.Equal(t, "0", authInfo.GetIdentifier())
		assert.Empty(t, authInfo.GetTokenPermissions())
		assert.Equal(t, []string{"dashboard.grafana.app/dashboards:get"}, authInfo.GetTokenDelegatedPermissions())
	})
}

func TestAuthInfo_NewIDTokenAuthInfo(t *testing.T) {
	t.Run("default to identity actor if id param is nil", func(t *testing.T) {
		at := Claims[AccessTokenClaims]{
			Rest: AccessTokenClaims{
				Actor: &ActorClaims{
					Subject: "user-subject",
					IDTokenClaims: IDTokenClaims{
						Type: types.TypeUser,
					},
				},
			},
		}

		authInfo := NewIDTokenAuthInfo(at, nil)
		assert.Equal(t, "user-subject", authInfo.id.Subject)
	})
}

func TestAuthInfo_getIdInfo(t *testing.T) {
	t.Run("without identity actor", func(t *testing.T) {
		at := Claims[AccessTokenClaims]{}
		idInfo := getIdInfo(at)
		var nilClaims *Claims[IDTokenClaims]
		assert.Equal(t, nilClaims, idInfo)
	})

	t.Run("with identity actor", func(t *testing.T) {
		at := Claims[AccessTokenClaims]{
			Rest: AccessTokenClaims{
				Actor: &ActorClaims{
					Subject: "user-subject",
					IDTokenClaims: IDTokenClaims{
						Type: types.TypeUser,
					},
				},
			},
		}

		idInfo := getIdInfo(at)
		assert.Equal(t, "user-subject", idInfo.Subject)
	})

	t.Run("should not use nested namespace", func(t *testing.T) {
		at := Claims[AccessTokenClaims]{
			Rest: AccessTokenClaims{
				Namespace: "at-namespace",
				Actor: &ActorClaims{
					Subject: "user-subject",
					IDTokenClaims: IDTokenClaims{
						Namespace: "id-namespace",
						Type:      types.TypeUser,
					},
				},
			},
		}

		idInfo := getIdInfo(at)
		assert.Equal(t, "at-namespace", idInfo.Rest.Namespace)
	})
}

func TestAuthInfo_GetTokenPermissions(t *testing.T) {
	tests := []struct {
		name           string
		authInfo       *AuthInfo
		expectedResult []string
	}{
		{
			name: "No ID token, return access token permissions",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Rest: AccessTokenClaims{
						Permissions: []string{"read", "write"},
					},
				},
			},
			expectedResult: []string{"read", "write"},
		},
		{
			name: "ID token with non-access policy type, return empty permissions",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Rest: AccessTokenClaims{
						Permissions: []string{"read", "write"},
					},
				},
				id: &Claims[IDTokenClaims]{
					Rest: IDTokenClaims{
						Type: types.TypeUser,
					},
				},
			},
			expectedResult: []string{},
		},
		{
			name: "ID token with access policy type, return access token permissions",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Rest: AccessTokenClaims{
						Permissions: []string{"read", "write"},
					},
				},
				id: &Claims[IDTokenClaims]{
					Rest: IDTokenClaims{
						Type: types.TypeAccessPolicy,
					},
				},
			},
			expectedResult: []string{"read", "write"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.authInfo.GetTokenPermissions()
			assert.Equal(t, tt.expectedResult, result)
		})
	}
}

func TestAuthInfo_GetSubject(t *testing.T) {
	tests := []struct {
		name     string
		authInfo *AuthInfo
		expected string
	}{
		{
			name: "ID token is present, return ID token subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
				},
				id: &Claims[IDTokenClaims]{
					Claims: jwt.Claims{
						Subject: "id_subject",
					},
				},
			},
			expected: "id_subject",
		},
		{
			name: "No ID token, actor is present, return actor subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{Subject: "actor_subject"},
					},
				},
				id: nil,
			},
			expected: "actor_subject",
		},
		{
			name: "No ID token, no actor, return access token subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{},
				},
				id: nil,
			},
			expected: "at_subject",
		},
		{
			name: "No ID token, actor is nil, return access token subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: nil,
					},
				},
				id: nil,
			},
			expected: "at_subject",
		},
		{
			name: "No ID token, nested actor level 2, return innermost actor subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{
							Subject: "actor1_subject",
							Actor: &ActorClaims{
								Subject: "actor2_subject",
							},
						},
					},
				},
				id: nil,
			},
			expected: "actor2_subject",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.authInfo.GetSubject()
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestAuthInfo_GetName(t *testing.T) {
	tests := []struct {
		name     string
		authInfo *AuthInfo
		expected string
	}{
		{
			name: "ID token is present, return ID token name",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
				},
				id: &Claims[IDTokenClaims]{
					Rest: IDTokenClaims{
						DisplayName: "id_name",
					},
					Claims: jwt.Claims{
						Subject: "id_subject",
					},
				},
			},
			expected: "id_name",
		},
		{
			name: "No ID token, actor is present, return actor subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{
							Subject: "actor_subject",
						},
					},
				},
				id: nil,
			},
			expected: "actor_subject",
		},
		{
			name: "No ID token, no actor, return access token subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{},
				},
				id: nil,
			},
			expected: "at_subject",
		},
		{
			name: "No ID token, actor is nil, return access token subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: nil,
					},
				},
				id: nil,
			},
			expected: "at_subject",
		},
		{
			name: "No ID token, nested actor level 2, return innermost actor subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{
							Subject: "actor1_subject",
							Actor: &ActorClaims{
								Subject: "actor2_subject",
							},
						},
					},
				},
				id: nil,
			},
			expected: "actor2_subject",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.authInfo.GetName()
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestAuthInfo_GetUID(t *testing.T) {
	tests := []struct {
		name     string
		authInfo *AuthInfo
		expected string
	}{
		{
			name: "ID token is present, return ID token UID",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
				},
				id: &Claims[IDTokenClaims]{
					Rest: IDTokenClaims{
						Type:       "type",
						Identifier: "identifier",
					},
				},
			},
			expected: "type:identifier",
		},
		{
			name: "No ID token, actor is present, return actor subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{
							Subject: "actor_subject",
						},
					},
				},
				id: nil,
			},
			expected: "actor_subject",
		},
		{
			name: "No ID token, no actor, return access token subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{},
				},
				id: nil,
			},
			expected: "at_subject",
		},
		{
			name: "No ID token, actor is nil, return access token subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: nil,
					},
				},
				id: nil,
			},
			expected: "at_subject",
		},
		{
			name: "No ID token, nested actor level 2, return innermost actor subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{
							Subject: "actor1_subject",
							Actor: &ActorClaims{
								Subject: "actor2_subject",
							},
						},
					},
				},
				id: nil,
			},
			expected: "actor2_subject",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.authInfo.GetUID()
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestAuthInfo_GetIdentifier(t *testing.T) {
	tests := []struct {
		name     string
		authInfo *AuthInfo
		expected string
	}{
		{
			name: "ID token is present, return ID token identifier",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
				},
				id: &Claims[IDTokenClaims]{
					Rest: IDTokenClaims{
						Type:       "type",
						Identifier: "identifier",
					},
				},
			},
			expected: "identifier",
		},
		{
			name: "No ID token, actor is present, return actor identifier from subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{
							Subject: "access-policy:identifier",
						},
					},
				},
				id: nil,
			},
			expected: "identifier",
		},
		{
			name: "No ID token, no actor, return access token identifier from subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "access-policy:identifier",
					},
					Rest: AccessTokenClaims{},
				},
				id: nil,
			},
			expected: "identifier",
		},
		{
			name: "No ID token, actor is nil, return access token identifier from subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "access-policy:identifier",
					},
					Rest: AccessTokenClaims{
						Actor: nil,
					},
				},
				id: nil,
			},
			expected: "identifier",
		},
		{
			name: "No ID token, nested actor level 2, return innermost actor identifier from subject",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{
							Subject: "access-policy:identifier1",
							Actor: &ActorClaims{
								Subject: "access-policy:identifier2",
							},
						},
					},
				},
				id: nil,
			},
			expected: "identifier2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.authInfo.GetIdentifier()
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestAuthInfo_GetGroups(t *testing.T) {
	tests := []struct {
		name     string
		authInfo *AuthInfo
		expected []string
	}{
		{
			name: "ID token is present with groups, return ID token groups",
			authInfo: &AuthInfo{
				id: &Claims[IDTokenClaims]{
					Rest: IDTokenClaims{
						Groups: []string{"group1", "group2"},
					},
				},
			},
			expected: []string{"group1", "group2"},
		},
		{
			name: "ID token is present without groups, return nil",
			authInfo: &AuthInfo{
				id: &Claims[IDTokenClaims]{
					Rest: IDTokenClaims{
						Type: types.TypeUser,
					},
				},
			},
			expected: nil,
		},
		{
			name: "No ID token, no actor, return nil",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
				},
				id: nil,
			},
			expected: nil,
		},
		{
			name: "No ID token, actor with groups, return actor groups",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{
							Subject: "actor_subject",
							IDTokenClaims: IDTokenClaims{
								Type:   types.TypeUser,
								Groups: []string{"actor-group"},
							},
						},
					},
				},
				id: nil,
			},
			expected: []string{"actor-group"},
		},
		{
			name: "No ID token, nested actor level 2, return innermost actor groups",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{
							Subject: "actor1_subject",
							IDTokenClaims: IDTokenClaims{
								Groups: []string{"actor1-group"},
							},
							Actor: &ActorClaims{
								Subject: "actor2_subject",
								IDTokenClaims: IDTokenClaims{
									Groups: []string{"actor2-group"},
								},
							},
						},
					},
				},
				id: nil,
			},
			expected: []string{"actor2-group"},
		},
		{
			name: "No ID token, actor without groups, return nil",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Claims: jwt.Claims{
						Subject: "at_subject",
					},
					Rest: AccessTokenClaims{
						Actor: &ActorClaims{
							Subject: "actor_subject",
						},
					},
				},
				id: nil,
			},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.authInfo.GetGroups()
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestAuthInfo_GetExtra_InnermostServiceIdentity(t *testing.T) {
	tests := []struct {
		name     string
		authInfo *AuthInfo
		expected map[string][]string
	}{
		{
			name: "with an access token without an actor, sets the innermost service identity from its metadata",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Rest: AccessTokenClaims{
						ServiceIdentity: "service-identity",
					},
				},
			},
			expected: map[string][]string{
				ServiceIdentityKey:          {"service-identity"},
				InnermostServiceIdentityKey: {"service-identity"},
			},
		},
		{
			name: "with an access token with nested actors, sets the innermost service identity from the innermost actor",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Rest: AccessTokenClaims{
						ServiceIdentity: "service-identity",
						Actor: &ActorClaims{
							ServiceIdentity: "actor-service-identity",
							Actor: &ActorClaims{
								ServiceIdentity: "nested-service-identity",
								Actor: &ActorClaims{
									ServiceIdentity: "innermost-service-identity",
								},
							},
						},
					},
				},
			},
			expected: map[string][]string{
				ServiceIdentityKey:          {"service-identity"},
				InnermostServiceIdentityKey: {"innermost-service-identity"},
			},
		},
		{
			name: "with an access token with an actor, preserves the innermost service identity even when empty",
			authInfo: &AuthInfo{
				at: Claims[AccessTokenClaims]{
					Rest: AccessTokenClaims{
						ServiceIdentity: "service-identity",
						Actor: &ActorClaims{
							ServiceIdentity: "",
						},
					},
				},
			},
			expected: map[string][]string{
				ServiceIdentityKey:          {"service-identity"},
				InnermostServiceIdentityKey: {""},
			},
		},
		{
			name: "with an ID token only, does not set any service identity",
			authInfo: &AuthInfo{
				id: &Claims[IDTokenClaims]{
					Rest: IDTokenClaims{
						Type:       "type",
						Identifier: "identifier",
					},
				},
			},
			expected: map[string][]string{
				InnermostServiceIdentityKey: nil,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, tt.authInfo.GetExtra())
		})
	}
}
