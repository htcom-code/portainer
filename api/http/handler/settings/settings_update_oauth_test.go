package settings

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/oauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubFileService struct {
	portainer.FileService
}

func (stubFileService) DeleteTLSFiles(folder string) error { return nil }

func newSettingsTestHandler(t *testing.T) (*Handler, dataservices.DataStore) {
	t.Helper()

	_, dataStore := datastore.MustNewTestStore(t, true, false)

	return &Handler{DataStore: dataStore, FileService: stubFileService{}}, dataStore
}

func storedSettings(t *testing.T, dataStore dataservices.DataStore) *portainer.Settings {
	t.Helper()

	var settings *portainer.Settings
	require.NoError(t, dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		settings, err = tx.Settings().Settings()

		return err
	}))

	return settings
}

// update sends a settings update and returns the settings as the API answers them
func update(t *testing.T, handler *Handler, payload string) (*portainer.Settings, int) {
	t.Helper()

	req := httptest.NewRequest(http.MethodPut, "/settings", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")

	rr := httptest.NewRecorder()
	if handlerErr := handler.settingsUpdate(rr, req); handlerErr != nil {
		return nil, handlerErr.StatusCode
	}

	var settings portainer.Settings
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &settings))

	return &settings, rr.Code
}

const googleProvider = `{
	"Name": "Google", "Kind": "google", "ClientID": "google-client", "ClientSecret": "google-secret",
	"AuthorizationURI": "https://accounts.google.com/o/oauth2/v2/auth", "AccessTokenURI": "https://oauth2.googleapis.com/token",
	"RedirectURI": "https://portainer.example.com/", "UserIdentifier": "email", "Scopes": "openid email", "SSO": true,
	"AllowedEmailDomains": ["Example.com"]
}`

const githubProvider = `{
	"Name": "GitHub", "Kind": "github", "ClientID": "github-client", "ClientSecret": "github-secret",
	"AuthorizationURI": "https://github.com/login/oauth/authorize", "AccessTokenURI": "https://github.com/login/oauth/access_token",
	"ResourceURI": "https://api.github.com/user", "RedirectURI": "https://portainer.example.com/", "DefaultTeamID": 5
}`

func TestSettingsUpdate_OAuthProviders(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	answered, status := update(t, handler, `{"AuthenticationMethod": 3, "InternalAuthPolicy": "everyone", "OAuthProviders": [`+googleProvider+`,`+githubProvider+`]}`)
	require.Equal(t, http.StatusOK, status)

	// The API never answers a secret
	require.Len(t, answered.OAuthProviders, 2)
	for _, provider := range answered.OAuthProviders {
		assert.Empty(t, provider.ClientSecret)
		assert.NotEmpty(t, provider.ID)
	}
	assert.Empty(t, answered.OAuthSettings.ClientSecret)
	assert.Nil(t, answered.OAuthSettings.KubeSecretKey)
	assert.Equal(t, portainer.InternalAuthPolicyEveryone, answered.InternalAuthPolicy)

	stored := storedSettings(t, dataStore)
	require.Len(t, stored.OAuthProviders, 2)

	google, github := stored.OAuthProviders[0], stored.OAuthProviders[1]
	assert.Equal(t, "google-secret", google.ClientSecret)
	assert.Equal(t, oauth.GoogleIssuer, google.Issuer)
	assert.Equal(t, []string{"example.com"}, google.AllowedEmailDomains)
	assert.Equal(t, portainer.OAuthUserMatchNone, google.ExistingUserMatch)
	assert.Equal(t, "login", github.UserIdentifier)

	// The single configuration mirrors the first provider for older clients
	assert.Equal(t, "google-client", stored.OAuthSettings.ClientID)
	assert.Equal(t, "google-secret", stored.OAuthSettings.ClientSecret)
	assert.Equal(t, answered.OAuthSettings.AuthorizationURI, google.AuthorizationURI)

	// Identities linked to the providers
	require.NoError(t, dataStore.OAuthIdentity().Create(&portainer.OAuthIdentity{ProviderID: google.ID, Subject: "1", UserID: 2}))
	require.NoError(t, dataStore.OAuthIdentity().Create(&portainer.OAuthIdentity{ProviderID: github.ID, Subject: "1", UserID: 3}))

	// What the settings screen does: send back what it read (no secret), GitHub first, Google edited
	github.ClientSecret = ""
	google.ClientSecret = ""
	google.Name = "Company Google"
	reordered, err := json.Marshal(map[string]any{"OAuthProviders": []portainer.OAuthProvider{github, google}})
	require.NoError(t, err)

	_, status = update(t, handler, string(reordered))
	require.Equal(t, http.StatusOK, status)

	stored = storedSettings(t, dataStore)
	require.Len(t, stored.OAuthProviders, 2)
	assert.Equal(t, github.ID, stored.OAuthProviders[0].ID)
	assert.Equal(t, "github-secret", stored.OAuthProviders[0].ClientSecret, "an empty secret keeps the stored one")
	assert.Equal(t, "Company Google", stored.OAuthProviders[1].Name)
	assert.Equal(t, "google-secret", stored.OAuthProviders[1].ClientSecret)
	assert.Equal(t, "github-client", stored.OAuthSettings.ClientID)
	assert.Equal(t, portainer.InternalAuthPolicyEveryone, stored.InternalAuthPolicy, "a field that is not sent is not changed")

	identities, err := dataStore.OAuthIdentity().ReadAll()
	require.NoError(t, err)
	assert.Len(t, identities, 2)

	// Removing a provider removes its identity links
	onlyGoogle, err := json.Marshal(map[string]any{"OAuthProviders": []portainer.OAuthProvider{google}})
	require.NoError(t, err)

	_, status = update(t, handler, string(onlyGoogle))
	require.Equal(t, http.StatusOK, status)

	identities, err = dataStore.OAuthIdentity().ReadAll()
	require.NoError(t, err)
	require.Len(t, identities, 1)
	assert.Equal(t, google.ID, identities[0].ProviderID)

	// An update that does not mention the providers leaves them alone
	_, status = update(t, handler, `{"LogoURL": ""}`)
	require.Equal(t, http.StatusOK, status)

	stored = storedSettings(t, dataStore)
	assert.Len(t, stored.OAuthProviders, 1)

	// An empty list removes them all
	_, status = update(t, handler, `{"OAuthProviders": []}`)
	require.Equal(t, http.StatusOK, status)

	stored = storedSettings(t, dataStore)
	assert.Empty(t, stored.OAuthProviders)
	assert.Empty(t, stored.OAuthSettings.ClientID)
}

func TestSettingsUpdate_OAuthValidation(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	f := func(payload string) {
		t.Helper()

		_, status := update(t, handler, payload)
		assert.Equal(t, http.StatusBadRequest, status)
	}

	f(`{"InternalAuthPolicy": "admin"}`)
	f(`{"InternalAuthPolicy": ""}`)
	f(`{"OAuthProviders": [{"Name": "Broken", "Kind": "custom"}]}`)
	f(`{"OAuthProviders": [` + strings.Replace(googleProvider, `"google"`, `"okta"`, 1) + `]}`)
	f(`{"OAuthProviders": [` + googleProvider + `,` + googleProvider + `]}`)
	f(`{"OAuthProviders": [` + strings.Replace(githubProvider, `https://api.github.com/user`, ``, 1) + `]}`)

	stored := storedSettings(t, dataStore)
	assert.Empty(t, stored.OAuthProviders, "a refused update stores nothing")
}

func TestSettingsUpdate_LegacyOAuthSettings(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	const legacy = `{"AuthenticationMethod": 3, "OAuthSettings": {
		"ClientID": "client", "ClientSecret": "secret", "AuthorizationURI": "https://sso.example.com/authorize",
		"AccessTokenURI": "https://sso.example.com/token", "ResourceURI": "https://sso.example.com/userinfo",
		"RedirectURI": "https://portainer.example.com/", "UserIdentifier": "username", "Scopes": "profile", "SSO": true
	}}`

	// A client that only knows the single configuration creates the first provider
	answered, status := update(t, handler, legacy)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, answered.OAuthProviders, 1)
	assert.Empty(t, answered.OAuthProviders[0].ClientSecret)

	stored := storedSettings(t, dataStore)
	require.Len(t, stored.OAuthProviders, 1)
	assert.Equal(t, oauth.LegacyProviderID, stored.OAuthProviders[0].ID)
	assert.Equal(t, "secret", stored.OAuthProviders[0].ClientSecret)
	assert.Equal(t, "secret", stored.OAuthSettings.ClientSecret)

	// ...and then edits it, keeping the secret it does not resend
	_, status = update(t, handler, strings.Replace(strings.Replace(legacy, `"client"`, `"other-client"`, 1), `"ClientSecret": "secret", `, ``, 1))
	require.Equal(t, http.StatusOK, status)

	stored = storedSettings(t, dataStore)
	require.Len(t, stored.OAuthProviders, 1)
	assert.Equal(t, "other-client", stored.OAuthProviders[0].ClientID)
	assert.Equal(t, "secret", stored.OAuthProviders[0].ClientSecret)

	// When both are sent, the list wins and the single configuration follows it
	_, status = update(t, handler, `{"OAuthSettings": {"ClientID": "ignored"}, "OAuthProviders": [`+githubProvider+`]}`)
	require.Equal(t, http.StatusOK, status)

	stored = storedSettings(t, dataStore)
	require.Len(t, stored.OAuthProviders, 1)
	assert.Equal(t, "github-client", stored.OAuthProviders[0].ClientID)
	assert.Equal(t, "github-client", stored.OAuthSettings.ClientID)
}
