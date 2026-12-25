package publicurl

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalize(t *testing.T) {
	t.Parallel()

	valid := func(raw, expected string) {
		t.Helper()

		normalized, err := Normalize(raw)
		require.NoError(t, err, raw)
		assert.Equal(t, expected, normalized, raw)
	}

	// Not configured
	valid("", "")
	valid("   ", "")

	valid("https://gateway.example.com", "https://gateway.example.com")
	valid("https://gateway.example.com/", "https://gateway.example.com")
	valid("https://Gateway.Example.com/Portainer/", "https://gateway.example.com/Portainer")
	valid(" https://gateway.example.com:8443/tools/portainer ", "https://gateway.example.com:8443/tools/portainer")
	valid("http://192.168.1.10:9000", "http://192.168.1.10:9000")
	valid("http://[::1]:9000/portainer", "http://[::1]:9000/portainer")

	invalid := func(raw string) {
		t.Helper()

		_, err := Normalize(raw)
		require.Error(t, err, raw)
	}

	invalid("gateway.example.com/portainer")
	invalid("/portainer")
	invalid("ftp://gateway.example.com")
	invalid("javascript:alert(1)")
	invalid("https://")
	invalid("https://:8443/portainer")
	invalid("https://user:password@gateway.example.com")
	invalid("https://gateway.example.com/portainer?x=1")
	invalid("https://gateway.example.com/portainer?")
	invalid("https://gateway.example.com/portainer#!/auth")

	// The path becomes a cookie Path and a redirection target
	invalid("https://gateway.example.com/portainer/../other")
	invalid("https://gateway.example.com/./portainer")
	invalid("https://gateway.example.com//portainer")
	invalid("https://gateway.example.com/port;ainer")
	invalid("https://gateway.example.com/port%2Fainer")
	invalid("https://gateway.example.com/port ainer")
	invalid("https://gateway.example.com/a, b")
}

func TestPaths(t *testing.T) {
	t.Parallel()

	const root, sub = "https://gateway.example.com", "https://gateway.example.com/tools/portainer"

	// Not configured: what Portainer always did
	assert.False(t, IsSet(""))
	assert.Empty(t, Path(""))
	assert.Equal(t, "/", CookiePath(""))
	assert.Equal(t, "/api/auth/oauth", CookiePath("", "api/auth/oauth"))
	assert.Empty(t, Resolve("", "api/mcp"), "no public URL is ever guessed")
	assert.False(t, IsHTTPS(""))

	assert.True(t, IsSet(root))
	assert.Empty(t, Path(root))
	assert.Equal(t, "/", CookiePath(root))
	assert.Equal(t, "/api/auth/oauth", CookiePath(root, "/api/auth/oauth/"))
	assert.Equal(t, "https://gateway.example.com/", Resolve(root, ""))
	assert.Equal(t, "https://gateway.example.com/api/mcp", Resolve(root, "api/mcp"))
	assert.True(t, IsHTTPS(root))

	assert.Equal(t, "/tools/portainer", Path(sub))
	assert.Equal(t, "/tools/portainer", CookiePath(sub))
	assert.Equal(t, "/tools/portainer/api/auth/oauth", CookiePath(sub, "api", "auth/oauth"))
	assert.Equal(t, "https://gateway.example.com/tools/portainer/", Resolve(sub, ""))
	assert.Equal(t, "https://gateway.example.com/tools/portainer/api/mcp", Resolve(sub, "/api/mcp"))

	assert.False(t, IsHTTPS("http://192.168.1.10:9000"))
}

func TestMatchesHost(t *testing.T) {
	t.Parallel()

	f := func(publicURL, host string, expected bool) {
		t.Helper()
		assert.Equal(t, expected, MatchesHost(publicURL, host), "%s <- %s", publicURL, host)
	}

	// Default ports, written or not on either side
	f("https://gateway.example.com/portainer", "gateway.example.com", true)
	f("https://gateway.example.com/portainer", "Gateway.Example.COM", true)
	f("https://gateway.example.com/portainer", "gateway.example.com:443", true)
	f("https://gateway.example.com:443/portainer", "gateway.example.com", true)
	f("http://gateway.example.com", "gateway.example.com:80", true)
	f("http://gateway.example.com", "gateway.example.com", true)

	// Another port
	f("https://gateway.example.com:8443/portainer", "gateway.example.com:8443", true)
	f("https://gateway.example.com:8443/portainer", "gateway.example.com:9443", false)
	f("https://gateway.example.com/portainer", "gateway.example.com:9443", false)
	f("https://gateway.example.com/portainer", "gateway.example.com:80", false)
	f("http://gateway.example.com", "gateway.example.com:443", false)

	// A Host without port is the default port: not a public URL on another port. A gateway on another
	// port must forward the port (nginx: $http_host, not $host), or its users get host-wide cookies
	f("https://gateway.example.com:8443/portainer", "gateway.example.com", false)

	// Another host
	f("https://gateway.example.com/portainer", "10.0.0.5:9443", false)
	f("https://gateway.example.com/portainer", "10.0.0.5", false)
	f("https://gateway.example.com/portainer", "gateway.example.com.evil.example.org", false)
	f("https://gateway.example.com/portainer", "evil-gateway.example.com", false)
	f("https://[2001:db8::1]:8443", "[2001:db8::1]:8443", true)
	f("https://[2001:db8::1]:8443", "[2001:db8::2]:8443", false)

	// Nothing to compare
	f("", "gateway.example.com", false)
	f("https://gateway.example.com", "", false)
	f("https://gateway.example.com", "not a host", false)
}
