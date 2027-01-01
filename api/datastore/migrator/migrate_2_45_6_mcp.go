package migrator

import portainer "github.com/portainer/portainer/api"

// upgradeMCPSettings_2_45_6 applies the current defaults of the MCP settings
// once; see portainer.UpgradeMCPSettings. It can run more than once.
func (m *Migrator) upgradeMCPSettings_2_45_6() error {
	settings, err := m.settingsService.Settings()
	if err != nil {
		return err
	}

	if !portainer.UpgradeMCPSettings(settings) {
		return nil
	}

	return m.settingsService.UpdateSettings(settings)
}
