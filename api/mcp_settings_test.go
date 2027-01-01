package portainer

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUpgradeMCPSettings(t *testing.T) {
	t.Parallel()

	// Never enabled: the defaults apply.
	unused := &Settings{}
	assert.True(t, UpgradeMCPSettings(unused))
	assert.Equal(t, DefaultMCPSettings(), unused.MCPSettings)

	// In use: what was refused stays refused.
	used := &Settings{EnableMCPServer: true, MCPSettings: MCPSettings{EnableProxy: true}}
	assert.True(t, UpgradeMCPSettings(used))
	assert.Equal(t, MCPSettings{DefaultsVersion: 1, EnableProxy: true, ExtraProtection: true}, used.MCPSettings)

	// Once only: a later choice of the administrator is kept.
	used.MCPSettings.ExtraProtection = false
	unused.MCPSettings.AllowWrites = false
	assert.False(t, UpgradeMCPSettings(used))
	assert.False(t, UpgradeMCPSettings(unused))
	assert.False(t, used.MCPSettings.ExtraProtection)
	assert.False(t, unused.MCPSettings.AllowWrites)
}
