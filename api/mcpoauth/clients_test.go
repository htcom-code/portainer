package mcpoauth

import (
	"testing"

	portainer "github.com/portainer/portainer/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAllowsRedirect(t *testing.T) {
	t.Parallel()

	native := Client{RedirectURIs: []string{"http://localhost/callback", "http://127.0.0.1/callback"}}
	hosted := Client{RedirectURIs: []string{"https://claude.ai/api/mcp/auth_callback"}}
	fixed := Client{RedirectURIs: []string{"http://127.0.0.1:33418/", "https://vscode.dev/redirect"}}
	v6 := Client{RedirectURIs: []string{"http://[::1]/callback"}}

	for _, tc := range []struct {
		name      string
		client    Client
		presented string
		allowed   bool
	}{
		{"exact https", hosted, "https://claude.ai/api/mcp/auth_callback", true},
		{"https with a port is another address", hosted, "https://claude.ai:8443/api/mcp/auth_callback", false},
		{"https longer path", hosted, "https://claude.ai/api/mcp/auth_callback/x", false},
		{"https path prefix", hosted, "https://claude.ai/api/mcp/auth", false},
		{"https added query", hosted, "https://claude.ai/api/mcp/auth_callback?next=https://evil.example", false},
		{"https trailing slash", hosted, "https://claude.ai/api/mcp/auth_callback/", false},
		{"https host suffix", hosted, "https://claude.ai.evil.example/api/mcp/auth_callback", false},
		{"https host prefix", hosted, "https://evilclaude.ai/api/mcp/auth_callback", false},
		{"https credentials", hosted, "https://claude.ai@evil.example/api/mcp/auth_callback", false},
		{"https downgraded", hosted, "http://claude.ai/api/mcp/auth_callback", false},
		{"https upper case host", hosted, "https://CLAUDE.AI/api/mcp/auth_callback", false},
		{"https encoded path", hosted, "https://claude.ai/api/mcp/auth%5Fcallback", false},
		{"https fragment", hosted, "https://claude.ai/api/mcp/auth_callback#x", false},

		{"loopback name, free port", native, "http://localhost:43123/callback", true},
		{"loopback address, free port", native, "http://127.0.0.1:43123/callback", true},
		{"loopback without port", native, "http://localhost/callback", true},
		{"loopback other path", native, "http://localhost:43123/other", false},
		{"loopback added query", native, "http://localhost:43123/callback?x=1", false},
		{"loopback fragment", native, "http://localhost:43123/callback#x", false},
		{"loopback credentials", native, "http://user@localhost:43123/callback", false},
		{"loopback https is not what was registered", native, "https://localhost:43123/callback", false},
		{"host that starts like localhost", native, "http://localhost.evil.example:43123/callback", false},
		{"host that ends like localhost", native, "http://evil.localhost:43123/callback", false},
		{"credentials that look like localhost", native, "http://localhost:43123@evil.example/callback", false},
		{"another loopback form than registered", native, "http://[::1]:43123/callback", false},
		{"another loopback address than registered", native, "http://127.0.0.2:43123/callback", false},
		{"not loopback at all", native, "http://192.168.1.10:43123/callback", false},
		{"ipv6 loopback, free port", v6, "http://[::1]:43123/callback", true},
		{"ipv6 client does not open ipv4", v6, "http://127.0.0.1:43123/callback", false},

		{"registered port is still exact or free", fixed, "http://127.0.0.1:33418/", true},
		{"loopback with a registered port, another port", fixed, "http://127.0.0.1:40000/", true},
		{"loopback root path against registered root", fixed, "http://127.0.0.1:40000", false},

		{"empty", native, "", false},
		{"not a URL", native, "::::", false},
		{"custom scheme", native, "myapp://callback", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.allowed, tc.client.AllowsRedirect(tc.presented))
		})
	}
}

func TestValidateRedirectURI(t *testing.T) {
	t.Parallel()

	for _, valid := range []string{
		"https://claude.ai/api/mcp/auth_callback",
		"http://localhost/callback",
		"http://127.0.0.1:33418/",
		"http://[::1]/callback",
	} {
		assert.NoError(t, ValidateRedirectURI(valid), valid)
	}

	for _, invalid := range []string{
		"",
		"http://example.com/callback",
		"http://localhost.example.com/callback",
		"https://example.com/callback#fragment",
		"https://user:pw@example.com/callback",
		"https://*.example.com/callback",
		"myapp://callback",
		"javascript:alert(1)",
		"/relative",
		"https:///nohost",
	} {
		assert.Error(t, ValidateRedirectURI(invalid), invalid)
	}
}

func TestLoopbackOnly(t *testing.T) {
	t.Parallel()

	assert.True(t, Client{RedirectURIs: []string{"http://localhost/callback", "http://127.0.0.1/callback"}}.LoopbackOnly())
	assert.False(t, Client{RedirectURIs: []string{"http://127.0.0.1:33418/", "https://vscode.dev/redirect"}}.LoopbackOnly())
}

func TestValidateSettings(t *testing.T) {
	t.Parallel()

	client := func(id string, redirects ...string) portainer.MCPOAuthClient {
		return portainer.MCPOAuthClient{ID: id, Name: "Client " + id, RedirectURIs: redirects}
	}

	stored, err := ValidateSettings(portainer.MCPOAuthSettings{
		Enabled:             true,
		ClientDocumentHosts: []string{" Claude.AI ", "vscode.dev", "claude.ai", ""},
		Clients:             []portainer.MCPOAuthClient{client(" inspector ", "http://localhost/callback")},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"claude.ai", "vscode.dev"}, stored.ClientDocumentHosts)
	assert.Equal(t, "inspector", stored.Clients[0].ID)

	// nil keeps meaning "the default"; an empty list means "none"
	stored, err = ValidateSettings(portainer.MCPOAuthSettings{})
	require.NoError(t, err)
	assert.Nil(t, stored.ClientDocumentHosts)

	stored, err = ValidateSettings(portainer.MCPOAuthSettings{ClientDocumentHosts: []string{}})
	require.NoError(t, err)
	assert.NotNil(t, stored.ClientDocumentHosts)
	assert.Empty(t, stored.ClientDocumentHosts)

	for name, settings := range map[string]portainer.MCPOAuthSettings{
		"host with scheme":       {ClientDocumentHosts: []string{"https://claude.ai"}},
		"host with port":         {ClientDocumentHosts: []string{"claude.ai:8443"}},
		"host with path":         {ClientDocumentHosts: []string{"claude.ai/oauth"}},
		"ip address":             {ClientDocumentHosts: []string{"169.254.169.254"}},
		"single label":           {ClientDocumentHosts: []string{"localhost"}},
		"wildcard":               {ClientDocumentHosts: []string{"*.example.com"}},
		"client without ID":      {Clients: []portainer.MCPOAuthClient{client("", "http://localhost/cb")}},
		"client ID is a URL":     {Clients: []portainer.MCPOAuthClient{client("https://claude.ai/oauth/claude-code-client-metadata", "http://localhost/cb")}},
		"client ID with a space": {Clients: []portainer.MCPOAuthClient{client("my client", "http://localhost/cb")}},
		"duplicate client":       {Clients: []portainer.MCPOAuthClient{client("a", "http://localhost/cb"), client("a", "http://localhost/cb")}},
		"client without name":    {Clients: []portainer.MCPOAuthClient{{ID: "a", RedirectURIs: []string{"http://localhost/cb"}}}},
		"client without URIs":    {Clients: []portainer.MCPOAuthClient{client("a")}},
		"http redirect":          {Clients: []portainer.MCPOAuthClient{client("a", "http://example.com/cb")}},
		"wildcard redirect":      {Clients: []portainer.MCPOAuthClient{client("a", "https://*.example.com/cb")}},
	} {
		_, err := ValidateSettings(settings)
		assert.Error(t, err, name)
	}
}

func TestCleanClientName(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "Claude Code", cleanClientName("  Claude\n Code\x00 "))
	assert.Equal(t, "abc", cleanClientName("a\u202eb\u2066c"))
	assert.Len(t, []rune(cleanClientName(string(make([]rune, 0, 300))+repeat("é", 300))), maxClientNameLen)
}

func repeat(s string, n int) string {
	out := ""
	for range n {
		out += s
	}

	return out
}

func TestTokens(t *testing.T) {
	t.Parallel()

	token, digest := newToken(AccessTokenPrefix, 42)
	assert.Equal(t, digest, Digest(token))
	assert.True(t, IsToken(token))

	id, ok := parseToken(AccessTokenPrefix, token)
	assert.True(t, ok)
	assert.Equal(t, portainer.MCPOAuthGrantID(42), id)

	_, ok = parseToken(RefreshTokenPrefix, token)
	assert.False(t, ok, "an access token is not a refresh token")

	for _, malformed := range []string{"", "pmo_", "pmo_42", "pmo_42_short", "pmo_0_" + randomString(), "pmo_-1_" + randomString(), "pmo_x_" + randomString(), "eyJhbGciOi.eyJ.sig"} {
		_, ok := parseToken(AccessTokenPrefix, malformed)
		assert.False(t, ok, malformed)
	}

	other, _ := newToken(AccessTokenPrefix, 42)
	assert.NotEqual(t, token, other)
	assert.False(t, IsToken("ptr_abcdef"), "an API key is not one of these tokens")
}

func TestUsablePublicURL(t *testing.T) {
	t.Parallel()

	assert.True(t, UsablePublicURL("https://gateway.example.com/portainer"))
	assert.True(t, UsablePublicURL("http://localhost:9000"))
	assert.True(t, UsablePublicURL("http://127.0.0.1:9000/portainer"))
	assert.False(t, UsablePublicURL("http://gateway.example.com/portainer"))
	assert.False(t, UsablePublicURL("http://localhost.example.com"))
	assert.False(t, UsablePublicURL(""))
}
