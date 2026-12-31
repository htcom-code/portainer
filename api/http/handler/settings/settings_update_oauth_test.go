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

	// The initial administrator
	require.NoError(t, dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return tx.User().Create(&portainer.User{Username: "admin", Role: portainer.AdministratorRole})
	}))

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

// Editing a provider in place: its identity links only survive when the stored subjects still name the same accounts
func TestSettingsUpdate_IdentityLinksFollowTheProviderConfiguration(t *testing.T) {
	t.Parallel()

	const custom = `{
		"ID": "default", "Name": "SSO", "Kind": "custom", "ClientID": "client", "ClientSecret": "secret",
		"AuthorizationURI": "https://sso.example.com/authorize", "AccessTokenURI": "https://sso.example.com/token",
		"ResourceURI": "https://sso.example.com/userinfo", "RedirectURI": "https://portainer.example.com/",
		"UserIdentifier": "email", "ExistingUserMatch": "username"
	}`

	f := func(name string, edit func(provider string) string, linksKept bool) {
		t.Helper()

		handler, dataStore := newSettingsTestHandler(t)

		_, status := update(t, handler, `{"OAuthProviders": [`+custom+`,`+googleProvider+`]}`)
		require.Equal(t, http.StatusOK, status, name)

		google := storedSettings(t, dataStore).OAuthProviders[1]
		require.NoError(t, dataStore.OAuthIdentity().Create(&portainer.OAuthIdentity{ProviderID: "default", Subject: "alice@example.com", UserID: 2}))
		require.NoError(t, dataStore.OAuthIdentity().Create(&portainer.OAuthIdentity{ProviderID: google.ID, Subject: "1234", UserID: 3}))

		googleJSON, err := json.Marshal(google)
		require.NoError(t, err)

		_, status = update(t, handler, `{"OAuthProviders": [`+edit(custom)+`,`+string(googleJSON)+`]}`)
		require.Equal(t, http.StatusOK, status, name)

		identities, err := dataStore.OAuthIdentity().ReadAll()
		require.NoError(t, err)

		providers := make([]string, 0, len(identities))
		for _, identity := range identities {
			providers = append(providers, identity.ProviderID)
		}

		// The links of the provider that was not edited are never touched
		if linksKept {
			assert.ElementsMatch(t, []string{"default", google.ID}, providers, name)
		} else {
			assert.Equal(t, []string{google.ID}, providers, name)
		}
	}

	replace := func(old, new string) func(string) string {
		return func(provider string) string {
			require.Contains(t, provider, old)
			return strings.Replace(provider, old, new, 1)
		}
	}

	f("nothing", func(provider string) string { return provider }, true)
	f("name", replace(`"Name": "SSO"`, `"Name": "Company SSO"`), true)
	f("secret not resent", replace(`, "ClientSecret": "secret"`, ``), true)
	f("matching option", replace(`"ExistingUserMatch": "username"`, `"ExistingUserMatch": "none"`), true)

	// The subject was the value of the e-mail claim...
	f("user identifier", replace(`"UserIdentifier": "email"`, `"UserIdentifier": "preferred_username"`), false)
	// ...an issuer turns it into "sub": the path to id_token verification for a converted provider
	f("issuer added", replace(`"UserIdentifier": "email"`, `"UserIdentifier": "email", "Issuer": "https://sso.example.com"`), false)
	f("another identity provider", replace(`https://sso.example.com/userinfo`, `https://other.example.com/userinfo`), false)
	f("kind", replace(`"Kind": "custom"`, `"Kind": "github", "AllowedEmailDomains": ["example.com"]`), false)
}

func TestSettingsUpdate_SecretIsNotSentToAnotherHost(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	_, status := update(t, handler, `{"OAuthProviders": [`+githubProvider+`]}`)
	require.Equal(t, http.StatusOK, status)

	stored := storedSettings(t, dataStore).OAuthProviders[0]
	stored.ClientSecret = ""
	stored.AccessTokenURI = "https://attacker.example.com/token"

	moved, err := json.Marshal(map[string]any{"OAuthProviders": []portainer.OAuthProvider{stored}})
	require.NoError(t, err)

	// What the API never returns cannot be redirected by an update that does not know it
	_, status = update(t, handler, string(moved))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "https://github.com/login/oauth/access_token", storedSettings(t, dataStore).OAuthProviders[0].AccessTokenURI)

	// Same through the single configuration
	_, status = update(t, handler, `{"OAuthSettings": {
		"ClientID": "github-client", "AuthorizationURI": "https://github.com/login/oauth/authorize",
		"AccessTokenURI": "https://attacker.example.com/token", "ResourceURI": "https://api.github.com/user",
		"RedirectURI": "https://portainer.example.com/", "UserIdentifier": "login"
	}}`)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "https://github.com/login/oauth/access_token", storedSettings(t, dataStore).OAuthProviders[0].AccessTokenURI)
}

// The single configuration is validated like the list it edits
func TestSettingsUpdate_LegacyOAuthSettingsAreValidated(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	legacy := func(logoutURI, accessTokenURI string) string {
		return `{"OAuthSettings": {
			"ClientID": "client", "ClientSecret": "secret", "AuthorizationURI": "https://sso.example.com/authorize",
			"AccessTokenURI": "` + accessTokenURI + `", "ResourceURI": "https://sso.example.com/userinfo",
			"RedirectURI": "https://portainer.example.com/", "UserIdentifier": "username", "LogoutURI": "` + logoutURI + `"
		}}`
	}

	// The logout URL ends up in location.href of every user who logs out
	_, status := update(t, handler, legacy("javascript:alert(document.cookie)", "https://sso.example.com/token"))
	assert.Equal(t, http.StatusBadRequest, status)

	_, status = update(t, handler, legacy("", "http://sso.example.com/token"))
	assert.Equal(t, http.StatusBadRequest, status)

	_, status = update(t, handler, `{"OAuthSettings": {"ClientID": "client"}}`)
	assert.Equal(t, http.StatusBadRequest, status)

	assert.Empty(t, storedSettings(t, dataStore).OAuthProviders)
	assert.Empty(t, storedSettings(t, dataStore).OAuthSettings.ClientID)

	_, status = update(t, handler, legacy("https://sso.example.com/logout", "https://sso.example.com/token"))
	require.Equal(t, http.StatusOK, status)

	_, status = update(t, handler, legacy("javascript:alert(document.cookie)", "https://sso.example.com/token"))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "https://sso.example.com/logout", storedSettings(t, dataStore).OAuthProviders[0].LogoutURI)
	assert.Equal(t, "https://sso.example.com/logout", storedSettings(t, dataStore).OAuthSettings.LogoutURI)
}

// An older client sends the single configuration back, as it read it, with every setting it saves. That is
// not an edit: it must neither fail on a provider converted from a configuration the rules no longer
// accept, nor drop its links.
func TestSettingsUpdate_LegacyOAuthSettingsEchoIsNotAnEdit(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	// As the migration leaves it: plain http was accepted before
	require.NoError(t, dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		settings, err := tx.Settings().Settings()
		if err != nil {
			return err
		}

		settings.OAuthSettings = portainer.OAuthSettings{
			ClientID: "client", ClientSecret: "secret", AuthorizationURI: "http://keycloak.lan/authorize",
			AccessTokenURI: "http://keycloak.lan/token", ResourceURI: "http://keycloak.lan/userinfo",
			RedirectURI: "http://portainer.lan/", UserIdentifier: "username", SSO: true, KubeSecretKey: []byte("0123456789abcdef0123456789abcdef"),
		}
		settings.OAuthProviders = []portainer.OAuthProvider{oauth.ProviderFromLegacy(settings.OAuthSettings)}

		return tx.Settings().UpdateSettings(settings)
	}))
	require.NoError(t, dataStore.OAuthIdentity().Create(&portainer.OAuthIdentity{ProviderID: oauth.LegacyProviderID, Subject: "alice", UserID: 2}))

	read, status := update(t, handler, `{}`)
	require.Equal(t, http.StatusOK, status)

	echo, err := json.Marshal(map[string]any{"OAuthSettings": read.OAuthSettings, "LogoURL": ""})
	require.NoError(t, err)

	_, status = update(t, handler, string(echo))
	require.Equal(t, http.StatusOK, status)

	stored := storedSettings(t, dataStore)
	require.Len(t, stored.OAuthProviders, 1)
	assert.Equal(t, "secret", stored.OAuthProviders[0].ClientSecret)
	assert.Equal(t, "secret", stored.OAuthSettings.ClientSecret)
	assert.Equal(t, []byte("0123456789abcdef0123456789abcdef"), stored.OAuthSettings.KubeSecretKey)

	identities, err := dataStore.OAuthIdentity().ReadAll()
	require.NoError(t, err)
	assert.Len(t, identities, 1)

	// An actual edit of it is held to the current rules
	read.OAuthSettings.Scopes = "profile"
	edit, err := json.Marshal(map[string]any{"OAuthSettings": read.OAuthSettings})
	require.NoError(t, err)

	_, status = update(t, handler, string(edit))
	assert.Equal(t, http.StatusBadRequest, status)
}

func TestSettingsUpdate_PublicProvidersNeedARestrictionToProvisionUsers(t *testing.T) {
	t.Parallel()

	handler, _ := newSettingsTestHandler(t)

	provisioning := func(provider string) string {
		return strings.Replace(provider, `"Name"`, `"OAuthAutoCreateUsers": true, "Name"`, 1)
	}

	// Google with allowed domains
	_, status := update(t, handler, `{"OAuthProviders": [`+provisioning(googleProvider)+`]}`)
	assert.Equal(t, http.StatusOK, status)

	// Google and GitHub without: any account in the world would get a user, in the default team
	_, status = update(t, handler, `{"OAuthProviders": [`+provisioning(strings.Replace(googleProvider, `["Example.com"]`, `[]`, 1))+`]}`)
	assert.Equal(t, http.StatusBadRequest, status)

	_, status = update(t, handler, `{"OAuthProviders": [`+provisioning(githubProvider)+`]}`)
	assert.Equal(t, http.StatusBadRequest, status)
}

// With OAuth active and password login refused, the initial administrator is the way back in
func TestSettingsUpdate_KeepsARecoveryPath(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	createUser := func(user *portainer.User) {
		require.NoError(t, dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error { return tx.User().Create(user) }))
	}

	createUser(&portainer.User{Username: "other-admin", Role: portainer.AdministratorRole})

	_, status := update(t, handler, `{"AuthenticationMethod": 3, "InternalAuthPolicy": "nobody"}`)
	require.Equal(t, http.StatusOK, status)

	_, status = update(t, handler, `{"AuthenticationMethod": 1}`)
	require.Equal(t, http.StatusOK, status)

	// The initial administrator is removed
	require.NoError(t, dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error { return tx.User().Delete(1) }))

	_, status = update(t, handler, `{"AuthenticationMethod": 3}`)
	assert.Equal(t, http.StatusBadRequest, status)

	_, status = update(t, handler, `{"AuthenticationMethod": 3, "InternalAuthPolicy": "admins"}`)
	assert.Equal(t, http.StatusOK, status)

	_, status = update(t, handler, `{"InternalAuthPolicy": "nobody"}`)
	assert.Equal(t, http.StatusBadRequest, status)

	// Other settings can still be saved, and leaving OAuth is always possible
	_, status = update(t, handler, `{"LogoURL": ""}`)
	assert.Equal(t, http.StatusOK, status)
}

func TestSettingsUpdate_PublicURL(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	assert.Empty(t, storedSettings(t, dataStore).PublicURL, "not configured by default")

	answered, status := update(t, handler, `{"PublicURL": " https://Gateway.Example.com/portainer/ "}`)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "https://gateway.example.com/portainer", answered.PublicURL)
	assert.Equal(t, "https://gateway.example.com/portainer", storedSettings(t, dataStore).PublicURL)

	// Another setting does not touch it
	_, status = update(t, handler, `{"LogoURL": ""}`)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "https://gateway.example.com/portainer", storedSettings(t, dataStore).PublicURL)

	for _, invalid := range []string{"gateway.example.com", "javascript:alert(1)", "https://gateway.example.com/a?b=c", "https://gateway.example.com/a/../b", "https://user@gateway.example.com"} {
		body, err := json.Marshal(map[string]string{"PublicURL": invalid})
		require.NoError(t, err)

		_, status = update(t, handler, string(body))
		assert.Equal(t, http.StatusBadRequest, status, invalid)
	}
	assert.Equal(t, "https://gateway.example.com/portainer", storedSettings(t, dataStore).PublicURL)

	// An empty value removes it
	_, status = update(t, handler, `{"PublicURL": ""}`)
	require.Equal(t, http.StatusOK, status)
	assert.Empty(t, storedSettings(t, dataStore).PublicURL)
}

func TestSettingsUpdate_OneAutoLoginProvider(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	auto := func(provider string) string {
		return strings.Replace(provider, `"Name"`, `"AutoLogin": true, "Name"`, 1)
	}

	_, status := update(t, handler, `{"OAuthProviders": [`+auto(googleProvider)+`,`+auto(githubProvider)+`]}`)
	assert.Equal(t, http.StatusBadRequest, status)

	_, status = update(t, handler, `{"AuthenticationMethod": 3, "PublicURL": "https://gateway.example.com/portainer", "OAuthProviders": [`+googleProvider+`,`+auto(githubProvider)+`]}`)
	require.Equal(t, http.StatusOK, status)

	// The login screen learns which provider to go to, and nothing else new
	public := generatePublicSettings(storedSettings(t, dataStore))
	require.Len(t, public.OAuthProviders, 2)
	assert.False(t, public.OAuthProviders[0].AutoLogin)
	assert.True(t, public.OAuthProviders[1].AutoLogin)

	body, err := json.Marshal(public)
	require.NoError(t, err)
	assert.NotContains(t, string(body), "gateway.example.com", "the public URL is not part of the public settings")
}
