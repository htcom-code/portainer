package migrator

import (
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/oauth"

	"github.com/rs/zerolog/log"
)

// migrateOAuthSettingsToProviders_2_45_6 turns the single OAuth configuration into the first entry of
// the provider list, and pins the internal login policy to what the server enforced until now.
//
// The converted provider keeps matching users by username, as the single configuration always did, so
// that existing users are linked to their identity on their next login instead of being refused.
func (m *Migrator) migrateOAuthSettingsToProviders_2_45_6() error {
	log.Info().Msg("migrating the OAuth settings to a list of providers")

	settings, err := m.settingsService.Settings()
	if err != nil {
		return err
	}

	if settings.OAuthProviders == nil {
		settings.OAuthProviders = []portainer.OAuthProvider{}
	}

	if len(settings.OAuthProviders) == 0 && oauth.IsLegacyConfigured(settings.OAuthSettings) {
		settings.OAuthProviders = append(settings.OAuthProviders, oauth.ProviderFromLegacy(settings.OAuthSettings))
	}

	// Until now, with OAuth active, only the initial administrator could sign in with a password
	if !oauth.ValidInternalAuthPolicy(settings.InternalAuthPolicy) {
		settings.InternalAuthPolicy = portainer.InternalAuthPolicyNobody
	}

	return m.settingsService.UpdateSettings(settings)
}
