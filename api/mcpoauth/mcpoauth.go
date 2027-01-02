// Package mcpoauth is the OAuth 2.1 authorization server that signs users in
// to the MCP endpoint, as the authorization part of the Model Context
// Protocol asks for: public clients only, PKCE with S256, one resource (the
// MCP endpoint), opaque tokens of which only a digest is stored.
//
// The package holds the rules; the HTTP side is in api/http/handler/mcpoauth.
package mcpoauth

import (
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/publicurl"
)

const (
	// ScopeRead allows the tools that read.
	ScopeRead = "mcp:read"
	// ScopeWrite allows the tools that change something, when the MCP
	// settings allow writes at the time of the call.
	ScopeWrite = "mcp:write"
	// ScopeOffline is accepted because clients add it when it is listed. A
	// refresh token is issued with every grant, whether it is asked or not.
	ScopeOffline = "offline_access"

	// RequestTTL is how long an authorization request may wait for the
	// user's decision.
	RequestTTL = 10 * time.Minute
	// CodeTTL is how long an authorization code can be exchanged.
	CodeTTL = time.Minute
	// AccessTokenTTL is the lifetime of an access token.
	AccessTokenTTL = 15 * time.Minute
	// RefreshTokenTTL is how long a refresh token stays valid when it is
	// not used. Every use starts the period again.
	RefreshTokenTTL = 30 * 24 * time.Hour
	// GrantTTL is when a grant ends whatever its use.
	GrantTTL = 90 * 24 * time.Hour
	// RefreshGrace is how long after a rotation the replaced refresh token
	// is refused without consequence: two refreshes sent together, or one
	// repeated after a lost answer, are not a leak.
	RefreshGrace = 10 * time.Second

	issuerLocation   = "api/oauth"
	resourceLocation = "api/mcp"
)

// DefaultClientDocumentHosts are the hosts whose client ID metadata
// documents are fetched when the setting was never saved.
var DefaultClientDocumentHosts = []string{"claude.ai", "vscode.dev"}

// Config is what the settings say about the authorization server at one
// point in time.
type Config struct {
	// Enabled is true when tokens are issued and accepted.
	Enabled bool
	// Issuer identifies the authorization server; its endpoints are below.
	Issuer string
	// Resource is the address of the MCP endpoint, the only audience.
	Resource string
	// PublicURL is the address users reach Portainer at.
	PublicURL string
	// AllowWrites mirrors the MCP setting.
	AllowWrites bool
	// DocumentHosts are the hosts client documents are fetched from.
	DocumentHosts []string
	// Clients are the clients registered by an administrator.
	Clients []portainer.MCPOAuthClient
	// Epoch tells authorizations that were started before something they may
	// rest on was withdrawn from those started since.
	Epoch int
}

// ConfigFromSettings derives the configuration from the settings.
func ConfigFromSettings(settings *portainer.Settings) Config {
	oauth := settings.MCPSettings.OAuth

	hosts := oauth.ClientDocumentHosts
	if hosts == nil {
		hosts = DefaultClientDocumentHosts
	}

	return Config{
		Enabled:       settings.EnableMCPServer && oauth.Enabled && UsablePublicURL(settings.PublicURL),
		Issuer:        publicurl.Resolve(settings.PublicURL, issuerLocation),
		Resource:      publicurl.Resolve(settings.PublicURL, resourceLocation),
		PublicURL:     settings.PublicURL,
		AllowWrites:   settings.MCPSettings.AllowWrites,
		DocumentHosts: hosts,
		Clients:       oauth.Clients,
		Epoch:         oauth.Epoch,
	}
}

// UsablePublicURL tells whether an authorization server can be served at the
// public URL: every address of it must be HTTPS. Plain HTTP is accepted for a
// loopback host, which is how a local installation is tried out and what
// clients accept as well.
func UsablePublicURL(publicURL string) bool {
	u, err := url.Parse(publicURL)
	if err != nil || u.Host == "" {
		return false
	}

	return u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname()))
}

// Endpoint returns the address of an endpoint of the authorization server.
func (c Config) Endpoint(name string) string {
	return c.Issuer + "/" + name
}

// ConsentURL returns the address of the consent page for a sealed request.
func (c Config) ConsentURL(sealed string) string {
	return publicurl.Resolve(c.PublicURL, "") + "#!/mcp-oauth/consent?request=" + url.QueryEscape(sealed)
}

// ResourceMetadataURL is where the protected resource metadata is served. It
// is under the public path, so that a gateway that only routes that path to
// Portainer needs no rule for it.
func (c Config) ResourceMetadataURL() string {
	return c.Resource + "/.well-known/oauth-protected-resource"
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}

	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

// acceptsClient tells whether a client is still one the settings accept: a
// registered client that is still registered, or a client whose document is
// on a host that is still allowed. A grant is not used for a client that an
// administrator has removed.
func (c Config) acceptsClient(clientID string) bool {
	for _, registered := range c.Clients {
		if registered.ID == clientID {
			return true
		}
	}

	if !IsDocumentClientID(clientID) {
		return false
	}

	u, err := url.Parse(clientID)

	return err == nil && slices.Contains(c.DocumentHosts, strings.ToLower(u.Hostname()))
}

// stillValid tells whether an authorization request, or the code it led to,
// can still be completed: it was made for the address the endpoint has now and
// for a client that is accepted, and nothing it may rest on was withdrawn
// since, not even if it was put back.
func (c Config) stillValid(request PendingRequest) bool {
	return request.Resource == c.Resource && request.Epoch == c.Epoch && c.acceptsClient(request.ClientID)
}

// isLoopbackRedirect tells whether a redirect URI returns to the computer
// the browser runs on.
func isLoopbackRedirect(redirectURI string) bool {
	u, err := url.Parse(redirectURI)

	return err == nil && isLoopbackHost(u.Hostname())
}

// sameResource compares a resource indicator with the MCP endpoint. A
// trailing slash is tolerated: clients differ on it.
func sameResource(presented, resource string) bool {
	return resource != "" && strings.TrimSuffix(presented, "/") == resource
}
