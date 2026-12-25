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
	settings, err := m.settingsService.Settings()
	if err != nil {
		return err
	}

	changed := false

	if settings.OAuthProviders == nil {
		settings.OAuthProviders = []portainer.OAuthProvider{}
		changed = true
	}

	if len(settings.OAuthProviders) == 0 && oauth.IsLegacyConfigured(settings.OAuthSettings) {
		log.Info().Msg("migrating the single OAuth configuration to the first entry of the provider list")

		settings.OAuthProviders = append(settings.OAuthProviders, oauth.ProviderFromLegacy(settings.OAuthSettings))
		changed = true
	}

	// Until now, with OAuth active, only the initial administrator could sign in with a password
	if !oauth.ValidInternalAuthPolicy(settings.InternalAuthPolicy) {
		settings.InternalAuthPolicy = portainer.InternalAuthPolicyNobody
		changed = true
	}

	// The function also runs at the end of every migration (see Always): it must leave a converted database alone
	if !changed {
		return nil
	}

	return m.settingsService.UpdateSettings(settings)
}
