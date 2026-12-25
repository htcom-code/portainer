package migrator

import (
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/database/boltdb"
	"github.com/portainer/portainer/api/dataservices/settings"
	"github.com/portainer/portainer/api/logs"
	"github.com/portainer/portainer/api/oauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func migrateOAuthSettings(t *testing.T, before *portainer.Settings) *portainer.Settings {
	t.Helper()

	conn := &boltdb.DbConnection{Path: t.TempDir()}
	require.NoError(t, conn.Open())
	defer logs.CloseAndLogErr(conn)

	settingsSvc, err := settings.NewService(conn)
	require.NoError(t, err)
	require.NoError(t, settingsSvc.UpdateSettings(before))

	m := NewMigrator(&MigratorParameters{SettingsService: settingsSvc})

	// Migrations may run more than once
	require.NoError(t, m.migrateOAuthSettingsToProviders_2_45_6())
	require.NoError(t, m.migrateOAuthSettingsToProviders_2_45_6())

	after, err := settingsSvc.Settings()
	require.NoError(t, err)

	return after
}

func TestMigrateOAuthSettingsToProviders_2_45_6_SingleConfigurationBecomesFirstProvider(t *testing.T) {
	t.Parallel()

	legacy := portainer.OAuthSettings{
		ClientID:             "client",
		ClientSecret:         "secret",
		AuthorizationURI:     "https://sso.example.com/authorize",
		AccessTokenURI:       "https://sso.example.com/token",
		ResourceURI:          "https://sso.example.com/userinfo",
		RedirectURI:          "https://portainer.example.com/",
		UserIdentifier:       "preferred_username",
		Scopes:               "openid profile",
		OAuthAutoCreateUsers: true,
		DefaultTeamID:        4,
		SSO:                  true,
		LogoutURI:            "https://sso.example.com/logout",
		KubeSecretKey:        []byte("kube-secret"),
		AuthStyle:            oauth2.AuthStyleInParams,
	}

	after := migrateOAuthSettings(t, &portainer.Settings{
		AuthenticationMethod: portainer.AuthenticationOAuth,
		OAuthSettings:        legacy,
	})

	require.Len(t, after.OAuthProviders, 1, "running the migration twice does not duplicate the provider")

	provider := after.OAuthProviders[0]
	assert.Equal(t, oauth.LegacyProviderID, provider.ID)
	assert.Equal(t, "OAuth", provider.Name)
	assert.Equal(t, portainer.OAuthProviderKindCustom, provider.Kind)
	assert.Equal(t, legacy.ClientID, provider.ClientID)
	assert.Equal(t, legacy.ClientSecret, provider.ClientSecret)
	assert.Equal(t, legacy.AuthorizationURI, provider.AuthorizationURI)
	assert.Equal(t, legacy.AccessTokenURI, provider.AccessTokenURI)
	assert.Equal(t, legacy.ResourceURI, provider.ResourceURI)
	assert.Equal(t, legacy.RedirectURI, provider.RedirectURI)
	assert.Equal(t, legacy.UserIdentifier, provider.UserIdentifier)
	assert.Equal(t, legacy.Scopes, provider.Scopes)
	assert.True(t, provider.OAuthAutoCreateUsers)
	assert.Equal(t, legacy.DefaultTeamID, provider.DefaultTeamID)
	assert.True(t, provider.SSO)
	assert.Equal(t, legacy.LogoutURI, provider.LogoutURI)
	assert.Equal(t, legacy.AuthStyle, provider.AuthStyle)
	assert.Empty(t, provider.Issuer)
	assert.Empty(t, provider.AllowedEmailDomains)

	// Existing users were matched by username and still are, or they would be locked out
	assert.Equal(t, portainer.OAuthUserMatchUsername, provider.ExistingUserMatch)

	// Password login stays what it was: the initial administrator only
	assert.Equal(t, portainer.InternalAuthPolicyNobody, after.InternalAuthPolicy)

	// The single configuration is left as it was, including the kubeconfig key
	assert.Equal(t, legacy, after.OAuthSettings)
	assert.Equal(t, portainer.AuthenticationOAuth, after.AuthenticationMethod)
}

func TestMigrateOAuthSettingsToProviders_2_45_6_NothingConfigured(t *testing.T) {
	t.Parallel()

	after := migrateOAuthSettings(t, &portainer.Settings{
		AuthenticationMethod: portainer.AuthenticationInternal,
		OAuthSettings:        portainer.OAuthSettings{SSO: true, KubeSecretKey: []byte("kube-secret")},
	})

	assert.NotNil(t, after.OAuthProviders)
	assert.Empty(t, after.OAuthProviders)
	assert.Equal(t, portainer.InternalAuthPolicyNobody, after.InternalAuthPolicy)
	assert.Equal(t, []byte("kube-secret"), after.OAuthSettings.KubeSecretKey)
}

func TestMigrateOAuthSettingsToProviders_2_45_6_KeepsWhatIsAlreadyThere(t *testing.T) {
	t.Parallel()

	after := migrateOAuthSettings(t, &portainer.Settings{
		AuthenticationMethod: portainer.AuthenticationOAuth,
		OAuthSettings:        portainer.OAuthSettings{ClientID: "legacy", AuthorizationURI: "https://github.com/login/oauth/authorize"},
		OAuthProviders:       []portainer.OAuthProvider{{ID: "google-abc123", Name: "Google", Kind: portainer.OAuthProviderKindGoogle}},
		InternalAuthPolicy:   portainer.InternalAuthPolicyEveryone,
	})

	require.Len(t, after.OAuthProviders, 1)
	assert.Equal(t, "google-abc123", after.OAuthProviders[0].ID)
	assert.Equal(t, portainer.InternalAuthPolicyEveryone, after.InternalAuthPolicy)
}

// A database whose schema version is already above 2.45.6 (written by a later upstream version) never
// meets the 2.45.6 key. The conversion also runs with the migrations that always run.
func TestAlways_ConvertsOAuthSettingsWhateverTheSchemaVersion(t *testing.T) {
	t.Parallel()

	conn := &boltdb.DbConnection{Path: t.TempDir()}
	require.NoError(t, conn.Open())
	defer logs.CloseAndLogErr(conn)

	settingsSvc, err := settings.NewService(conn)
	require.NoError(t, err)
	require.NoError(t, settingsSvc.UpdateSettings(&portainer.Settings{
		AuthenticationMethod: portainer.AuthenticationOAuth,
		OAuthSettings: portainer.OAuthSettings{
			ClientID:         "client",
			ClientSecret:     "secret",
			AuthorizationURI: "https://github.com/login/oauth/authorize",
			AccessTokenURI:   "https://github.com/login/oauth/access_token",
			ResourceURI:      "https://api.github.com/user",
			UserIdentifier:   "login",
		},
	}))

	m := NewMigrator(&MigratorParameters{SettingsService: settingsSvc})
	require.NoError(t, m.Always())

	after, err := settingsSvc.Settings()
	require.NoError(t, err)
	require.Len(t, after.OAuthProviders, 1)

	// The flow of a converted configuration never changes, GitHub included: its users were named after
	// the login and are found by it
	provider := after.OAuthProviders[0]
	assert.Equal(t, oauth.LegacyProviderID, provider.ID)
	assert.Equal(t, "GitHub", provider.Name)
	assert.Equal(t, portainer.OAuthProviderKindCustom, provider.Kind)
	assert.Equal(t, portainer.OAuthUserMatchUsername, provider.ExistingUserMatch)
	assert.Equal(t, "secret", provider.ClientSecret)
	assert.Equal(t, portainer.InternalAuthPolicyNobody, after.InternalAuthPolicy)

	// An administrator who then removes every provider does not get it back at the next start
	after.OAuthProviders = []portainer.OAuthProvider{}
	oauth.SyncLegacySettings(after)
	require.NoError(t, settingsSvc.UpdateSettings(after))
	require.NoError(t, m.Always())

	after, err = settingsSvc.Settings()
	require.NoError(t, err)
	assert.Empty(t, after.OAuthProviders)

	// Migrators built without settings (other tests) are left alone
	require.NoError(t, NewMigrator(&MigratorParameters{}).Always())
}
