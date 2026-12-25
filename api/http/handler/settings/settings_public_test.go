package settings

import (
	"encoding/json"
	"testing"

	portainer "github.com/portainer/portainer/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestSettings() *portainer.Settings {
	return &portainer.Settings{
		AuthenticationMethod: portainer.AuthenticationOAuth,
		InternalAuthPolicy:   portainer.InternalAuthPolicyEveryone,
		OAuthProviders: []portainer.OAuthProvider{
			{
				ID:               "google-3f9a1c",
				Name:             "Google",
				Kind:             portainer.OAuthProviderKindGoogle,
				ClientID:         "google-client-id",
				ClientSecret:     "google-client-secret",
				AuthorizationURI: "https://accounts.google.com/o/oauth2/v2/auth",
				AccessTokenURI:   "https://oauth2.googleapis.com/token",
				RedirectURI:      "https://portainer.example.com/",
				LogoutURI:        "https://example.com/google-logout",
				Issuer:           "https://accounts.google.com",
			},
			{
				ID:           "github-0a1b2c",
				Name:         "GitHub",
				Kind:         portainer.OAuthProviderKindGitHub,
				ClientID:     "github-client-id",
				ClientSecret: "github-client-secret",
				LogoutURI:    "https://github.com/logout",
			},
		},
	}
}

func TestGeneratePublicSettings_OAuthProviders(t *testing.T) {
	t.Parallel()

	publicSettings := generatePublicSettings(newTestSettings())

	assert.Equal(t, portainer.AuthenticationOAuth, publicSettings.AuthenticationMethod)
	assert.Equal(t, portainer.InternalAuthPolicyEveryone, publicSettings.InternalAuthPolicy)

	assert.Equal(t, []publicOAuthProvider{
		{ID: "google-3f9a1c", Name: "Google", Kind: portainer.OAuthProviderKindGoogle, LoginURL: "api/auth/oauth/login?provider=google-3f9a1c", LogoutURI: "https://example.com/google-logout"},
		{ID: "github-0a1b2c", Name: "GitHub", Kind: portainer.OAuthProviderKindGitHub, LoginURL: "api/auth/oauth/login?provider=github-0a1b2c", LogoutURI: "https://github.com/logout"},
	}, publicSettings.OAuthProviders)

	// Older clients get the first provider, as a login that goes through the server
	assert.Equal(t, "api/auth/oauth/login?provider=google-3f9a1c", publicSettings.OAuthLoginURI)
	assert.Equal(t, "https://example.com/google-logout", publicSettings.OAuthLogoutURI)

	// Nothing about the client registration is public
	body, err := json.Marshal(publicSettings)
	require.NoError(t, err)
	assert.NotContains(t, string(body), "secret")
	assert.NotContains(t, string(body), "client-id")
	assert.NotContains(t, string(body), "oauth2.googleapis.com")
}

func TestGeneratePublicSettings_NoProviderWhenOAuthIsOff(t *testing.T) {
	t.Parallel()

	settings := newTestSettings()
	settings.AuthenticationMethod = portainer.AuthenticationInternal
	settings.InternalAuthPolicy = ""

	publicSettings := generatePublicSettings(settings)

	assert.NotNil(t, publicSettings.OAuthProviders, "the list is never null for the front end")
	assert.Empty(t, publicSettings.OAuthProviders)
	assert.Empty(t, publicSettings.OAuthLoginURI)
	assert.Empty(t, publicSettings.OAuthLogoutURI)
	assert.Equal(t, portainer.InternalAuthPolicyNobody, publicSettings.InternalAuthPolicy, "an unset policy is reported as what it means")
}
