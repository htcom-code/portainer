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
	f("logout URL with another scheme", func(p *portainer.OAuthProvider) { p.LogoutURI = "javascript:alert(1)" }, false)

	// Everything exchanged with the provider goes over https, except with a loopback address
	f("authorization URL over http", func(p *portainer.OAuthProvider) { p.AuthorizationURI = "http://sso.example.com/authorize" }, false)
	f("access token URL over http", func(p *portainer.OAuthProvider) { p.AccessTokenURI = "http://sso.example.com/token" }, false)
	f("resource URL over http", func(p *portainer.OAuthProvider) { p.ResourceURI = "http://sso.example.com/userinfo" }, false)
	f("issuer over http", func(p *portainer.OAuthProvider) { p.Issuer = "http://sso.example.com" }, false)
	f("logout URL over http", func(p *portainer.OAuthProvider) { p.LogoutURI = "http://sso.example.com/logout" }, false)
	f("loopback over http", func(p *portainer.OAuthProvider) {
		p.AuthorizationURI = "http://127.0.0.1:8080/authorize"
		p.AccessTokenURI = "http://localhost:8080/token"
		p.ResourceURI = "http://[::1]:8080/userinfo"
	}, true)
	f("host that only starts like a loopback address", func(p *portainer.OAuthProvider) { p.AccessTokenURI = "http://127.0.0.1.evil.example.com/token" }, false)

	// The redirect URL is Portainer's own address, often plain http on a private network
	f("redirect URL over http", func(p *portainer.OAuthProvider) { p.RedirectURI = "http://192.168.1.10:9000/" }, true)
	f("redirect URL with another scheme", func(p *portainer.OAuthProvider) { p.RedirectURI = "javascript:alert(1)" }, false)
	f("no token URL", func(p *portainer.OAuthProvider) { p.AccessTokenURI = "" }, false)
	f("no redirect URL", func(p *portainer.OAuthProvider) { p.RedirectURI = "" }, false)
	f("no resource URL without issuer", func(p *portainer.OAuthProvider) { p.ResourceURI = "" }, false)
	f("no resource URL with issuer", func(p *portainer.OAuthProvider) { p.ResourceURI = ""; p.Issuer = "https://sso.example.com" }, true)
	f("issuer is not a URL", func(p *portainer.OAuthProvider) { p.Issuer = "sso" }, false)
	f("logout URL is not a URL", func(p *portainer.OAuthProvider) { p.LogoutURI = "logout" }, false)
	f("microsoft without issuer", func(p *portainer.OAuthProvider) { p.Kind = portainer.OAuthProviderKindMicrosoft }, false)

	// Public providers: automatic provisioning needs a restriction, or anyone in the world gets a user
	public := func(kind portainer.OAuthProviderKind, autoCreate bool, domains ...string) func(p *portainer.OAuthProvider) {
		return func(p *portainer.OAuthProvider) {
			p.Kind = kind
			p.OAuthAutoCreateUsers = autoCreate
			p.AllowedEmailDomains = domains
		}
	}

	f("google, provisioning, any account", public(portainer.OAuthProviderKindGoogle, true), false)
	f("google, provisioning, allowed domain", public(portainer.OAuthProviderKindGoogle, true, "example.com"), true)
	f("google, no provisioning", public(portainer.OAuthProviderKindGoogle, false), true)
	f("github, provisioning, any account", public(portainer.OAuthProviderKindGitHub, true), false)
	f("github, provisioning, allowed domain", public(portainer.OAuthProviderKindGitHub, true, "example.com"), true)
	f("github, no provisioning", public(portainer.OAuthProviderKindGitHub, false), true)
	f("custom, provisioning: the administrator's own identity provider", public(portainer.OAuthProviderKindCustom, true), true)

	// The same for matching by the user identifier: whoever gets the name of a user would be that user
	byName := func(kind portainer.OAuthProviderKind, domains ...string) func(p *portainer.OAuthProvider) {
		return func(p *portainer.OAuthProvider) {
			p.Kind = kind
			p.ExistingUserMatch = portainer.OAuthUserMatchUsername
			p.AllowedEmailDomains = domains
		}
	}

	f("google, by name, any account", byName(portainer.OAuthProviderKindGoogle), false)
	f("google, by name, allowed domain", byName(portainer.OAuthProviderKindGoogle, "example.com"), true)
	f("github, by name, any account", byName(portainer.OAuthProviderKindGitHub), false)
	f("github, by name, allowed domain", byName(portainer.OAuthProviderKindGitHub, "example.com"), true)
	f("custom, by name", byName(portainer.OAuthProviderKindCustom), true)

	// The members of an organization are a restriction as well, for GitHub only
	organizations := func(kind portainer.OAuthProviderKind, entries ...string) func(p *portainer.OAuthProvider) {
		return func(p *portainer.OAuthProvider) {
			p.Kind = kind
			p.ResourceURI = "https://api.github.com/user"
			p.OAuthAutoCreateUsers = true
			p.ExistingUserMatch = portainer.OAuthUserMatchUsername
			p.AllowedGitHubOrganizations = entries
		}
	}

	f("github, provisioning and by name, allowed organization", organizations(portainer.OAuthProviderKindGitHub, "my-company"), true)
	f("github, allowed team", organizations(portainer.OAuthProviderKindGitHub, "my-company/platform_team"), true)
	f("github, blank organizations are no restriction", organizations(portainer.OAuthProviderKindGitHub, " ", ""), false)
	f("github, not an organization", organizations(portainer.OAuthProviderKindGitHub, "my company"), false)
	f("github, path in the organization", organizations(portainer.OAuthProviderKindGitHub, "my-company/../other"), false)
	f("github, team missing", organizations(portainer.OAuthProviderKindGitHub, "my-company/"), false)
	f("github, resource URL without the memberships", func(p *portainer.OAuthProvider) {
		organizations(portainer.OAuthProviderKindGitHub, "my-company")(p)
		p.ResourceURI = "https://api.github.com/me"
	}, false)
	f("google, allowed organization", organizations(portainer.OAuthProviderKindGoogle, "my-company"), false)
	f("custom, allowed organization", organizations(portainer.OAuthProviderKindCustom, "my-company"), false)

	// Microsoft: the tenant of the issuer is the restriction, an e-mail from Microsoft is never verified
	microsoft := func(issuer string, change func(p *portainer.OAuthProvider)) func(p *portainer.OAuthProvider) {
		return func(p *portainer.OAuthProvider) {
			p.Kind = portainer.OAuthProviderKindMicrosoft
			p.Issuer = issuer
			p.OAuthAutoCreateUsers = true
			if change != nil {
				change(p)
			}
		}
	}

	f("microsoft, one tenant", microsoft("https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0", nil), true)
	f("microsoft, any organisation", microsoft("https://login.microsoftonline.com/organizations/v2.0", nil), false)
	f("microsoft, any account", microsoft("https://login.microsoftonline.com/common/v2.0", nil), false)
	f("microsoft, personal accounts", microsoft("https://login.microsoftonline.com/consumers/v2.0", nil), false)
	f("microsoft, no tenant", microsoft("https://login.microsoftonline.com/v2.0", nil), false)
	f("microsoft, allowed domains", microsoft("https://login.microsoftonline.com/my-tenant/v2.0", func(p *portainer.OAuthProvider) {
		p.AllowedEmailDomains = []string{"example.com"}
	}), false)
	f("microsoft, matching by verified e-mail", microsoft("https://login.microsoftonline.com/my-tenant/v2.0", func(p *portainer.OAuthProvider) {
		p.ExistingUserMatch = portainer.OAuthUserMatchVerifiedEmail
	}), false)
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

	// ...and is required again when the host it is sent to changes: the stored secret is not handed to another host
	update.ClientSecret = ""
	update.AccessTokenURI = "https://attacker.example.com/token"
	_, err = NormalizeProviders([]portainer.OAuthProvider{update}, []portainer.OAuthProvider{existing})
	require.ErrorContains(t, err, "client secret must be entered again")

	update.ClientSecret = "new-secret"
	providers, err = NormalizeProviders([]portainer.OAuthProvider{update}, []portainer.OAuthProvider{existing})
	require.NoError(t, err)
	assert.Equal(t, "new-secret", providers[0].ClientSecret)

	update = existing
	update.ClientSecret = ""
	update.AccessTokenURI = "https://sso.example.com/oauth/v2/token"
	_, err = NormalizeProviders([]portainer.OAuthProvider{update}, []portainer.OAuthProvider{existing})
	require.NoError(t, err, "another path on the same host keeps the secret")

	// The secret is never sent to the issuer, which is only read
	update.Issuer = "https://issuer.example.com"
	_, err = NormalizeProviders([]portainer.OAuthProvider{update}, []portainer.OAuthProvider{existing})
	require.NoError(t, err)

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

	// Nothing configured, nothing created
	assert.Nil(t, ProvidersWithLegacy(nil, portainer.OAuthSettings{SSO: true, KubeSecretKey: []byte("kube-secret")}))

	// A write of the single configuration creates the first provider, with the flow it always had
	providers := ProvidersWithLegacy(nil, legacy)
	require.Len(t, providers, 1)

	provider := providers[0]
	assert.Equal(t, LegacyProviderID, provider.ID)
	assert.Equal(t, "GitHub", provider.Name)
	assert.Equal(t, portainer.OAuthProviderKindCustom, provider.Kind)
	assert.Equal(t, portainer.OAuthUserMatchUsername, provider.ExistingUserMatch)
	assert.Equal(t, "secret", provider.ClientSecret)
	assert.Equal(t, portainer.TeamID(3), provider.DefaultTeamID)
	assert.Equal(t, oauth2.AuthStyleInHeader, provider.AuthStyle)

	// A later one edits it, keeps what the single configuration does not know, and leaves the stored list alone
	providers[0].Name = "Renamed"
	providers[0].AllowedEmailDomains = []string{"example.com"}
	providers = append(providers, validProvider())

	legacy.ClientID = "other-client"
	edited := ProvidersWithLegacy(providers, legacy)
	require.Len(t, edited, 2)
	assert.Equal(t, "other-client", edited[0].ClientID)
	assert.Equal(t, "Renamed", edited[0].Name)
	assert.Equal(t, []string{"example.com"}, edited[0].AllowedEmailDomains)
	assert.Equal(t, "client", providers[0].ClientID)

	// The single configuration mirrors the first provider and keeps the kubeconfig key
	settings := &portainer.Settings{OAuthSettings: legacy, OAuthProviders: []portainer.OAuthProvider{edited[1], edited[0]}}
	SyncLegacySettings(settings)
	assert.Equal(t, "https://sso.example.com/authorize", settings.OAuthSettings.AuthorizationURI)
	assert.Equal(t, []byte("kube-secret"), settings.OAuthSettings.KubeSecretKey)

	// What an older client reads and sends back with any other setting is not an edit
	readBack := settings.OAuthSettings
	readBack.ClientSecret = ""
	readBack.KubeSecretKey = nil
	assert.False(t, LegacyChanged(readBack, settings.OAuthSettings))

	readBack.LogoutURI = "javascript:alert(1)"
	assert.True(t, LegacyChanged(readBack, settings.OAuthSettings))

	settings.OAuthProviders = nil
	SyncLegacySettings(settings)
	assert.Empty(t, settings.OAuthSettings.ClientID)
	assert.True(t, settings.OAuthSettings.SSO)
	assert.Equal(t, []byte("kube-secret"), settings.OAuthSettings.KubeSecretKey)

	// The name on the button is guessed from the host, not from a substring, and never changes the flow
	for authorizationURI, name := range map[string]string{
		"https://accounts.google.com/o/oauth2/auth":                       "Google",
		"https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize":  "Microsoft",
		"https://github.com/login/oauth/authorize":                        "GitHub",
		"https://sso.notgithub.com/authorize":                             "OAuth",
		"https://sso.example.com/authorize?next=https://github.com/login": "OAuth",
	} {
		converted := ProviderFromLegacy(portainer.OAuthSettings{AuthorizationURI: authorizationURI})
		assert.Equal(t, name, converted.Name, authorizationURI)
		assert.Equal(t, portainer.OAuthProviderKindCustom, converted.Kind, authorizationURI)
		assert.False(t, IsOIDC(&converted), authorizationURI)
	}
}

func TestIdentityNamespace(t *testing.T) {
	t.Parallel()

	same := func(name string, change func(p *portainer.OAuthProvider), base portainer.OAuthProvider, expected bool) {
		t.Helper()

		changed := base
		change(&changed)

		assert.Equal(t, expected, IdentityNamespace(&base) == IdentityNamespace(&changed), name)
	}

	plain := validProvider()

	same("name, secret, scopes, redirect URL", func(p *portainer.OAuthProvider) {
		p.Name, p.ClientSecret, p.Scopes, p.RedirectURI = "Other", "rotated", "a b", "https://other.example.com/"
	}, plain, true)
	same("client of a provider without issuer", func(p *portainer.OAuthProvider) { p.ClientID = "other" }, plain, true)
	same("path of the resource URL", func(p *portainer.OAuthProvider) { p.ResourceURI = "https://sso.example.com/v2/userinfo" }, plain, true)

	// The subject of a provider without issuer is the value of the user identifier
	same("user identifier", func(p *portainer.OAuthProvider) { p.UserIdentifier = "preferred_username" }, plain, false)
	same("another identity provider", func(p *portainer.OAuthProvider) { p.ResourceURI = "https://other.example.com/userinfo" }, plain, false)

	// Adding an issuer turns the subject into "sub"
	same("issuer added", func(p *portainer.OAuthProvider) { p.Issuer = "https://sso.example.com" }, plain, false)
	same("kind", func(p *portainer.OAuthProvider) { p.Kind = portainer.OAuthProviderKindGitHub }, plain, false)

	oidc := validProvider()
	oidc.Issuer = "https://sso.example.com"

	same("issuer", func(p *portainer.OAuthProvider) { p.Issuer = "https://other.example.com" }, oidc, false)
	same("trailing slash of the issuer", func(p *portainer.OAuthProvider) { p.Issuer += "/" }, oidc, true)
	same("user identifier of an OIDC provider", func(p *portainer.OAuthProvider) { p.UserIdentifier = "preferred_username" }, oidc, true)
	same("client of an OIDC provider", func(p *portainer.OAuthProvider) { p.ClientID = "other" }, oidc, true)

	// Microsoft subjects are pairwise: another application, other subjects
	microsoft := oidc
	microsoft.Kind = portainer.OAuthProviderKindMicrosoft
	same("client of a Microsoft provider", func(p *portainer.OAuthProvider) { p.ClientID = "other" }, microsoft, false)

	github := validProvider()
	github.Kind = portainer.OAuthProviderKindGitHub
	github.ResourceURI = "https://api.github.com/user"
	same("user identifier of GitHub", func(p *portainer.OAuthProvider) { p.UserIdentifier = "name" }, github, true)
	same("GitHub Enterprise Server", func(p *portainer.OAuthProvider) { p.ResourceURI = "https://github.example.com/api/v3/user" }, github, false)
}

func TestNormalizeProviders_OneAutoLogin(t *testing.T) {
	t.Parallel()

	first := validProvider()
	first.AutoLogin = true

	second := validProvider()
	second.Name = "Other"

	providers, err := NormalizeProviders([]portainer.OAuthProvider{first, second}, nil)
	require.NoError(t, err)
	assert.True(t, providers[0].AutoLogin)
	assert.False(t, providers[1].AutoLogin)

	// The login screen cannot go to two providers at once
	second.AutoLogin = true
	_, err = NormalizeProviders([]portainer.OAuthProvider{first, second}, nil)
	require.ErrorContains(t, err, "only one OAuth provider")
}

func TestLogoutURL(t *testing.T) {
	t.Parallel()

	const publicURL = "https://gateway.example.com/portainer"

	oidc := validProvider()
	oidc.Issuer = "https://sso.example.com"
	oidc.LogoutURI = "https://sso.example.com/logout"

	// An OpenID Connect provider is asked to send the browser back to Portainer
	assert.Equal(t,
		"https://sso.example.com/logout?client_id=client&post_logout_redirect_uri=https%3A%2F%2Fgateway.example.com%2Fportainer%2F",
		LogoutURL(&oidc, publicURL))

	// Without public URL there is nowhere to come back to: the URL is used as written
	assert.Equal(t, "https://sso.example.com/logout", LogoutURL(&oidc, ""))

	// What the administrator wrote is kept
	oidc.LogoutURI = "https://sso.example.com/logout?post_logout_redirect_uri=https%3A%2F%2Felsewhere.example.com%2F"
	assert.Equal(t, oidc.LogoutURI, LogoutURL(&oidc, publicURL))

	oidc.LogoutURI = "https://sso.example.com/logout?id_token_hint=abc&ui_locales=fr"
	assert.Equal(t,
		"https://sso.example.com/logout?id_token_hint=abc&post_logout_redirect_uri=https%3A%2F%2Fgateway.example.com%2Fportainer%2F&ui_locales=fr",
		LogoutURL(&oidc, publicURL))

	// No logout URL, no logout at the provider
	oidc.LogoutURI = ""
	assert.Empty(t, LogoutURL(&oidc, publicURL))

	// Providers that are not OpenID Connect do not know these parameters
	plain := validProvider()
	plain.LogoutURI = "https://sso.example.com/logout"
	assert.Equal(t, plain.LogoutURI, LogoutURL(&plain, publicURL))

	github := validProvider()
	github.Kind = portainer.OAuthProviderKindGitHub
	github.Issuer = "https://github.com"
	github.LogoutURI = "https://github.com/logout"
	assert.Equal(t, github.LogoutURI, LogoutURL(&github, publicURL))
}
