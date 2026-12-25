package oauth

import (
	"testing"

	portainer "github.com/portainer/portainer/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func validProvider() portainer.OAuthProvider {
	return portainer.OAuthProvider{
		Name:             "Company SSO",
		Kind:             portainer.OAuthProviderKindCustom,
		ClientID:         "client",
		ClientSecret:     "secret",
		AuthorizationURI: "https://sso.example.com/authorize",
		AccessTokenURI:   "https://sso.example.com/token",
		ResourceURI:      "https://sso.example.com/userinfo",
		RedirectURI:      "https://portainer.example.com/",
		UserIdentifier:   "email",
	}
}

func TestNormalizeProviders_Validation(t *testing.T) {
	t.Parallel()

	f := func(name string, change func(p *portainer.OAuthProvider), valid bool) {
		t.Helper()

		provider := validProvider()
		change(&provider)

		_, err := NormalizeProviders([]portainer.OAuthProvider{provider}, nil)
		if valid {
			require.NoError(t, err, name)
		} else {
			require.Error(t, err, name)
		}
	}

	f("valid", func(p *portainer.OAuthProvider) {}, true)
	f("no name", func(p *portainer.OAuthProvider) { p.Name = " " }, false)
	f("unknown kind", func(p *portainer.OAuthProvider) { p.Kind = "gitlab" }, false)
	f("no client id", func(p *portainer.OAuthProvider) { p.ClientID = "" }, false)
	f("no secret (public client)", func(p *portainer.OAuthProvider) { p.ClientSecret = "" }, true)
	f("no user identifier", func(p *portainer.OAuthProvider) { p.UserIdentifier = "" }, false)
	f("authorization URL is not a URL", func(p *portainer.OAuthProvider) { p.AuthorizationURI = "sso.example.com" }, false)
	f("authorization URL with another scheme", func(p *portainer.OAuthProvider) { p.AuthorizationURI = "javascript:alert(1)" }, false)
	f("no token URL", func(p *portainer.OAuthProvider) { p.AccessTokenURI = "" }, false)
	f("no redirect URL", func(p *portainer.OAuthProvider) { p.RedirectURI = "" }, false)
	f("no resource URL without issuer", func(p *portainer.OAuthProvider) { p.ResourceURI = "" }, false)
	f("no resource URL with issuer", func(p *portainer.OAuthProvider) { p.ResourceURI = ""; p.Issuer = "https://sso.example.com" }, true)
	f("issuer is not a URL", func(p *portainer.OAuthProvider) { p.Issuer = "sso" }, false)
	f("logout URL is not a URL", func(p *portainer.OAuthProvider) { p.LogoutURI = "logout" }, false)
	f("microsoft without issuer", func(p *portainer.OAuthProvider) { p.Kind = portainer.OAuthProviderKindMicrosoft }, false)
	f("unknown matching", func(p *portainer.OAuthProvider) { p.ExistingUserMatch = "email" }, false)
	f("invalid auth style", func(p *portainer.OAuthProvider) { p.AuthStyle = oauth2.AuthStyle(7) }, false)
	f("invalid domain", func(p *portainer.OAuthProvider) { p.AllowedEmailDomains = []string{"exa mple.com"} }, false)
	f("domain without dot", func(p *portainer.OAuthProvider) { p.AllowedEmailDomains = []string{"localhost"} }, false)
	f("invalid identifier", func(p *portainer.OAuthProvider) { p.ID = "../x" }, false)
}

func TestNormalizeProviders_Defaults(t *testing.T) {
	t.Parallel()

	google := validProvider()
	google.Name = "Google"
	google.Kind = portainer.OAuthProviderKindGoogle
	google.AllowedEmailDomains = []string{" @Example.COM ", "example.com", ""}

	github := validProvider()
	github.Name = "GitHub"
	github.Kind = portainer.OAuthProviderKindGitHub
	github.Issuer = "https://github.com"
	github.UserIdentifier = ""

	providers, err := NormalizeProviders([]portainer.OAuthProvider{google, github}, nil)
	require.NoError(t, err)
	require.Len(t, providers, 2)

	assert.Regexp(t, `^google-[0-9a-f]{6}$`, providers[0].ID)
	assert.Equal(t, GoogleIssuer, providers[0].Issuer)
	assert.Equal(t, portainer.OAuthUserMatchNone, providers[0].ExistingUserMatch, "matching existing users is opt-in")
	assert.Equal(t, []string{"example.com"}, providers[0].AllowedEmailDomains)
	assert.True(t, IsOIDC(&providers[0]))

	assert.Regexp(t, `^github-[0-9a-f]{6}$`, providers[1].ID)
	assert.Empty(t, providers[1].Issuer, "GitHub is not OpenID Connect")
	assert.Equal(t, "login", providers[1].UserIdentifier)
	assert.False(t, IsOIDC(&providers[1]))
}

func TestNormalizeProviders_SecretsAndIdentifiers(t *testing.T) {
	t.Parallel()

	existing := validProvider()
	existing.ID = "sso"

	// The secret is not sent back by the API: an update without secret keeps it
	update := existing
	update.ClientSecret = ""
	update.Name = "Renamed"

	added := validProvider()
	added.Name = "Other"
	added.ClientSecret = ""

	providers, err := NormalizeProviders([]portainer.OAuthProvider{update, added}, []portainer.OAuthProvider{existing})
	require.NoError(t, err)
	assert.Equal(t, "sso", providers[0].ID)
	assert.Equal(t, "secret", providers[0].ClientSecret)
	assert.NotEqual(t, "sso", providers[1].ID)
	assert.Empty(t, providers[1].ClientSecret, "a new provider does not inherit a secret")

	// A new secret replaces the old one
	update.ClientSecret = "rotated"
	providers, err = NormalizeProviders([]portainer.OAuthProvider{update}, []portainer.OAuthProvider{existing})
	require.NoError(t, err)
	assert.Equal(t, "rotated", providers[0].ClientSecret)

	// Identifiers and names are unique
	_, err = NormalizeProviders([]portainer.OAuthProvider{existing, update}, nil)
	require.Error(t, err)

	sameName := validProvider()
	sameName.Name = "company sso"
	_, err = NormalizeProviders([]portainer.OAuthProvider{validProvider(), sameName}, nil)
	require.Error(t, err)

	_, err = NormalizeProviders(make([]portainer.OAuthProvider, maxProviders+1), nil)
	require.Error(t, err)
}

func TestEmailDomainAllowed(t *testing.T) {
	t.Parallel()

	f := func(domains []string, email string, verified bool, expected bool) {
		t.Helper()

		provider := &portainer.OAuthProvider{AllowedEmailDomains: domains}
		info := &portainer.OAuthUserInfo{Email: email, EmailVerified: verified}

		assert.Equal(t, expected, EmailDomainAllowed(provider, info))
	}

	// Without list everybody passes, with or without e-mail
	f(nil, "", false, true)

	f([]string{"example.com"}, "jdoe@example.com", true, true)
	f([]string{"example.com"}, "jdoe@EXAMPLE.com", true, true)
	f([]string{"other.org", "example.com"}, "jdoe@example.com", true, true)

	// An unverified address proves nothing
	f([]string{"example.com"}, "jdoe@example.com", false, false)

	// The domain is compared whole
	f([]string{"example.com"}, "jdoe@evil-example.com", true, false)
	f([]string{"example.com"}, "jdoe@sub.example.com", true, false)
	f([]string{"example.com"}, "jdoe@example.com.evil.org", true, false)
	f([]string{"example.com"}, "example.com", true, false)
	f([]string{"example.com"}, "", true, false)
	f([]string{"example.com"}, "jdoe@example.com@evil.org", true, false)
}

func TestInternalLoginAllowed(t *testing.T) {
	t.Parallel()

	initialAdmin := &portainer.User{ID: 1, Role: portainer.AdministratorRole}
	admin := &portainer.User{ID: 2, Role: portainer.AdministratorRole}
	user := &portainer.User{ID: 3, Role: portainer.StandardUserRole}

	f := func(method portainer.AuthenticationMethod, policy portainer.InternalAuthPolicy, expectedInitialAdmin, expectedAdmin, expectedUser bool) {
		t.Helper()

		settings := &portainer.Settings{AuthenticationMethod: method, InternalAuthPolicy: policy}

		assert.Equal(t, expectedInitialAdmin, InternalLoginAllowed(settings, initialAdmin))
		assert.Equal(t, expectedAdmin, InternalLoginAllowed(settings, admin))
		assert.Equal(t, expectedUser, InternalLoginAllowed(settings, user))
	}

	// The policy only applies while OAuth is active
	f(portainer.AuthenticationInternal, portainer.InternalAuthPolicyNobody, true, true, true)

	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyEveryone, true, true, true)
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyAdmins, true, true, false)

	// The initial administrator always keeps a way in
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyNobody, true, false, false)

	// A database that never stored the policy behaves as before the setting existed
	f(portainer.AuthenticationOAuth, "", true, false, false)
	f(portainer.AuthenticationOAuth, "anything", true, false, false)
}

func TestLegacySettings(t *testing.T) {
	t.Parallel()

	legacy := portainer.OAuthSettings{
		ClientID:             "client",
		ClientSecret:         "secret",
		AuthorizationURI:     "https://github.com/login/oauth/authorize",
		AccessTokenURI:       "https://github.com/login/oauth/access_token",
		ResourceURI:          "https://api.github.com/user",
		RedirectURI:          "https://portainer.example.com/",
		UserIdentifier:       "login",
		Scopes:               "id email name",
		OAuthAutoCreateUsers: true,
		DefaultTeamID:        3,
		LogoutURI:            "https://github.com/logout",
		KubeSecretKey:        []byte("kube-secret"),
		AuthStyle:            oauth2.AuthStyleInHeader,
	}

	settings := &portainer.Settings{OAuthSettings: legacy}

	// Nothing configured, nothing created
	empty := &portainer.Settings{OAuthSettings: portainer.OAuthSettings{SSO: true, KubeSecretKey: []byte("kube-secret")}}
	ApplyLegacySettings(empty)
	assert.Empty(t, empty.OAuthProviders)

	// A write of the single configuration creates the first provider
	ApplyLegacySettings(settings)
	require.Len(t, settings.OAuthProviders, 1)

	provider := settings.OAuthProviders[0]
	assert.Equal(t, LegacyProviderID, provider.ID)
	assert.Equal(t, "GitHub", provider.Name)
	assert.Equal(t, portainer.OAuthProviderKindGitHub, provider.Kind)
	assert.Equal(t, portainer.OAuthUserMatchUsername, provider.ExistingUserMatch)
	assert.Equal(t, "secret", provider.ClientSecret)
	assert.Equal(t, portainer.TeamID(3), provider.DefaultTeamID)
	assert.Equal(t, oauth2.AuthStyleInHeader, provider.AuthStyle)

	// A later one updates it and keeps what the single configuration does not know
	settings.OAuthProviders[0].Name = "Renamed"
	settings.OAuthProviders[0].AllowedEmailDomains = []string{"example.com"}
	settings.OAuthProviders = append(settings.OAuthProviders, validProvider())
	settings.OAuthSettings.ClientID = "other-client"

	ApplyLegacySettings(settings)
	require.Len(t, settings.OAuthProviders, 2)
	assert.Equal(t, "other-client", settings.OAuthProviders[0].ClientID)
	assert.Equal(t, "Renamed", settings.OAuthProviders[0].Name)
	assert.Equal(t, []string{"example.com"}, settings.OAuthProviders[0].AllowedEmailDomains)

	// The single configuration mirrors the first provider and keeps the kubeconfig key
	settings.OAuthProviders[0], settings.OAuthProviders[1] = settings.OAuthProviders[1], settings.OAuthProviders[0]
	SyncLegacySettings(settings)
	assert.Equal(t, "https://sso.example.com/authorize", settings.OAuthSettings.AuthorizationURI)
	assert.Equal(t, []byte("kube-secret"), settings.OAuthSettings.KubeSecretKey)

	settings.OAuthProviders = nil
	SyncLegacySettings(settings)
	assert.Empty(t, settings.OAuthSettings.ClientID)
	assert.True(t, settings.OAuthSettings.SSO)
	assert.Equal(t, []byte("kube-secret"), settings.OAuthSettings.KubeSecretKey)

	// Google and Microsoft configurations stay plain OAuth2: turning them into OpenID Connect needs an
	// issuer and the openid scope, which an upgrade cannot guess without risking a lock-out
	google := ProviderFromLegacy(portainer.OAuthSettings{AuthorizationURI: "https://accounts.google.com/o/oauth2/auth"})
	assert.Equal(t, "Google", google.Name)
	assert.Equal(t, portainer.OAuthProviderKindCustom, google.Kind)
	assert.False(t, IsOIDC(&google))
}
