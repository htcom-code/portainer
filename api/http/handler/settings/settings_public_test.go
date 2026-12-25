package settings

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/pkg/libhttp"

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
		{ID: "google-3f9a1c", Name: "Google", Kind: portainer.OAuthProviderKindGoogle, LoginURL: "api/auth/oauth/login?provider=google-3f9a1c", LogoutURI: "https://example.com/google-logout", RedirectURI: "https://portainer.example.com/"},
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

// The public settings tell the login screen where each provider sends the browser back, and ask the
// provider to return to the public URL after a logout only for a browser that came through it.
func TestSettingsPublic_FollowsTheAddressOfTheRequest(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	require.NoError(t, dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		settings, err := tx.Settings().Settings()
		if err != nil {
			return err
		}

		settings.AuthenticationMethod = portainer.AuthenticationOAuth
		settings.PublicURL = "https://gateway.example.com/portainer"
		settings.OAuthProviders = []portainer.OAuthProvider{{
			ID: "sso", Name: "SSO", Kind: portainer.OAuthProviderKindCustom, Issuer: "https://sso.example.com", ClientID: "client",
			RedirectURI: "https://gateway.example.com/portainer/", LogoutURI: "https://sso.example.com/logout", AutoLogin: true,
		}}

		return tx.Settings().UpdateSettings(settings)
	}))

	request := func(host string, change func(r *http.Request)) publicOAuthProvider {
		t.Helper()

		req := httptest.NewRequest(http.MethodGet, "/settings/public", nil)
		req.Host = host
		req.RemoteAddr = "10.0.0.1:40000"
		if change != nil {
			change(req)
		}

		rr := httptest.NewRecorder()
		require.Nil(t, handler.settingsPublic(rr, req))

		var answer publicSettingsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &answer))
		require.Len(t, answer.OAuthProviders, 1)

		return answer.OAuthProviders[0]
	}

	public := func(host string) publicOAuthProvider { return request(host, nil) }

	gateway := public("gateway.example.com")
	assert.Equal(t, "https://gateway.example.com/portainer/", gateway.RedirectURI)
	assert.True(t, gateway.AutoLogin)
	assert.Contains(t, gateway.LogoutURI, "post_logout_redirect_uri=https%3A%2F%2Fgateway.example.com%2Fportainer%2F")

	// At Portainer's own address: the same redirect URL, for the login screen to see that a login would
	// not come back here, and a logout that does not send the browser to the gateway
	direct := public("10.0.0.5:9443")
	assert.Equal(t, "https://gateway.example.com/portainer/", direct.RedirectURI)
	assert.Equal(t, "https://sso.example.com/logout", direct.LogoutURI)

	// A gateway that sends another Host: recognised once it is a trusted proxy saying which host it was
	// asked for, exactly as the login and logout handlers do (one function for all of them). Before, this
	// handler only looked at Host, and such a gateway's users were left at the provider after a logout.
	forwarded := func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "gateway.example.com") }

	rewritten := request("portainer.internal:9000", forwarded)
	assert.Equal(t, "https://sso.example.com/logout", rewritten.LogoutURI, "an undeclared proxy is not believed")

	var err error
	handler.TrustedProxies, err = libhttp.ParseTrustedProxies([]string{"10.0.0.0/24"})
	require.NoError(t, err)

	rewritten = request("portainer.internal:9000", forwarded)
	assert.Contains(t, rewritten.LogoutURI, "post_logout_redirect_uri=https%3A%2F%2Fgateway.example.com%2Fportainer%2F")

	// ...and nobody else's X-Forwarded-Host
	outsider := request("10.0.0.5:9443", func(r *http.Request) {
		r.RemoteAddr = "203.0.113.9:40000"
		forwarded(r)
	})
	assert.Equal(t, "https://sso.example.com/logout", outsider.LogoutURI)
}

// The flag tells the application whether to show how to connect an MCP
// client without an access token. It is the effective state: the switch
// alone does nothing without the MCP endpoint and a usable public URL.
func TestGeneratePublicSettings_mcpOAuthEnabled(t *testing.T) {
	t.Parallel()

	settings := func(change func(*portainer.Settings)) *portainer.Settings {
		s := &portainer.Settings{PublicURL: "https://gateway.example.com/portainer", EnableMCPServer: true}
		s.MCPSettings.OAuth.Enabled = true
		change(s)

		return s
	}

	assert.True(t, generatePublicSettings(settings(func(*portainer.Settings) {})).MCPOAuthEnabled)
	assert.False(t, generatePublicSettings(&portainer.Settings{}).MCPOAuthEnabled)
	assert.False(t, generatePublicSettings(settings(func(s *portainer.Settings) { s.MCPSettings.OAuth.Enabled = false })).MCPOAuthEnabled)
	assert.False(t, generatePublicSettings(settings(func(s *portainer.Settings) { s.EnableMCPServer = false })).MCPOAuthEnabled)
	assert.False(t, generatePublicSettings(settings(func(s *portainer.Settings) { s.PublicURL = "" })).MCPOAuthEnabled)
	assert.False(t, generatePublicSettings(settings(func(s *portainer.Settings) { s.PublicURL = "http://gateway.example.com" })).MCPOAuthEnabled)
}
