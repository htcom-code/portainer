package portainer

// mcpDefaultsVersion is raised when the defaults of MCPSettings change.
const mcpDefaultsVersion = 1

// DefaultMCPSettings are the MCP settings of a new instance: those of the
// separate portainer-mcp server, so that what works with it works here.
func DefaultMCPSettings() MCPSettings {
	return MCPSettings{DefaultsVersion: mcpDefaultsVersion, AllowWrites: true, EnableProxy: true}
}

// UpgradeMCPSettings brings MCP settings stored before the current defaults up
// to date. An instance that serves the endpoint keeps the restrictions it has:
// nothing widens without an administrator. Any other one gets the defaults. It
// reports whether the settings changed.
func UpgradeMCPSettings(settings *Settings) bool {
	mcp := &settings.MCPSettings
	if mcp.DefaultsVersion >= mcpDefaultsVersion {
		return false
	}

	mcp.DefaultsVersion = mcpDefaultsVersion

	if settings.EnableMCPServer {
		mcp.ExtraProtection = true
	} else {
		mcp.AllowWrites = true
		mcp.EnableProxy = true
	}

	return true
}
