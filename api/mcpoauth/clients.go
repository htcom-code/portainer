package mcpoauth

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	portainer "github.com/portainer/portainer/api"
)

const (
	// ClientRegistered is a client an administrator registered.
	ClientRegistered = "registered"
	// ClientDocument is a client known by its metadata document.
	ClientDocument = "document"

	maxClients         = 50
	maxRedirectURIs    = 10
	maxClientNameLen   = 100
	maxClientIDLen     = 512
	maxRedirectURILen  = 512
	maxDocumentHosts   = 50
	maxDocumentHostLen = 253
)

// Client is a public OAuth client.
type Client struct {
	ID           string
	Name         string
	RedirectURIs []string
	// Kind is ClientRegistered or ClientDocument.
	Kind string
}

// ErrUnknownClient is returned for a client ID that names no client.
var ErrUnknownClient = errors.New("unknown client")

// ValidateRedirectURI checks a redirect URI at registration: HTTPS, or HTTP
// on a loopback host, without fragment, credentials or wildcard.
func ValidateRedirectURI(raw string) error {
	if raw == "" || len(raw) > maxRedirectURILen {
		return errors.New("a redirect URI must have between 1 and 512 characters")
	}

	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return fmt.Errorf("%q is not an absolute URL", raw)
	}

	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%q must not have a fragment", raw)
	}

	if u.User != nil {
		return fmt.Errorf("%q must not hold credentials", raw)
	}

	if strings.Contains(raw, "*") {
		return fmt.Errorf("%q must not hold a wildcard", raw)
	}

	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
	default:
		return fmt.Errorf("%q must use https, or http on localhost", raw)
	}

	return nil
}

// AllowsRedirect tells whether a client may be sent back to the presented
// redirect URI. The comparison is exact. The one exception is the port of a
// loopback redirect (RFC 8252 section 7.3): a native client listens on a
// port that is free when it starts. The exception also holds for the name
// "localhost", which is what Claude Code registers and sends.
func (c Client) AllowsRedirect(presented string) bool {
	if presented == "" || len(presented) > maxRedirectURILen {
		return false
	}

	if slices.Contains(c.RedirectURIs, presented) {
		return true
	}

	p, err := url.Parse(presented)
	if err != nil || p.Scheme != "http" || p.User != nil || p.Fragment != "" || strings.Contains(presented, "#") || !isLoopbackHost(p.Hostname()) {
		return false
	}

	for _, registered := range c.RedirectURIs {
		r, err := url.Parse(registered)
		if err != nil || r.Scheme != "http" || !isLoopbackHost(r.Hostname()) {
			continue
		}

		// Same loopback name, path and query; only the port may differ.
		if p.Hostname() == r.Hostname() && p.EscapedPath() == r.EscapedPath() && p.RawQuery == r.RawQuery {
			return true
		}
	}

	return false
}

// LoopbackOnly tells whether every redirect URI of the client is a loopback
// address: anything on the user's machine can claim to be such a client.
func (c Client) LoopbackOnly() bool {
	for _, registered := range c.RedirectURIs {
		if u, err := url.Parse(registered); err != nil || !isLoopbackHost(u.Hostname()) {
			return false
		}
	}

	return true
}

// RedirectHost returns the host a redirect URI sends the user to, with its
// port when it has one. The consent screen shows it: it is the one thing
// about a client that the client cannot choose freely.
func RedirectHost(redirectURI string) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return ""
	}

	return u.Host
}

// IsDocumentClientID tells whether a client ID is the address of a client ID
// metadata document.
func IsDocumentClientID(id string) bool {
	return strings.HasPrefix(id, "https://")
}

// ValidateSettings checks the OAuth part of the MCP settings before it is
// saved and returns the settings in the form they are stored in.
func ValidateSettings(settings portainer.MCPOAuthSettings) (portainer.MCPOAuthSettings, error) {
	if len(settings.Clients) > maxClients {
		return settings, fmt.Errorf("at most %d clients can be registered", maxClients)
	}

	clients := make([]portainer.MCPOAuthClient, 0, len(settings.Clients))
	seen := map[string]bool{}

	for _, client := range settings.Clients {
		client.ID = strings.TrimSpace(client.ID)
		client.Name = strings.TrimSpace(client.Name)

		switch {
		case client.ID == "" || len(client.ID) > maxClientIDLen:
			return settings, errors.New("a client needs an ID of at most 512 characters")
		case strings.ContainsAny(client.ID, " \t\r\n"):
			return settings, fmt.Errorf("client ID %q must not hold white space", client.ID)
		case strings.Contains(client.ID, "://"):
			// An address as client ID means a metadata document. A registered
			// client with such an ID would shadow the document.
			return settings, fmt.Errorf("client ID %q must not be an address: that form is reserved for client metadata documents", client.ID)
		case seen[client.ID]:
			return settings, fmt.Errorf("client ID %q is registered twice", client.ID)
		case client.Name == "" || len(client.Name) > maxClientNameLen:
			return settings, fmt.Errorf("client %q needs a name of at most %d characters", client.ID, maxClientNameLen)
		case len(client.RedirectURIs) == 0 || len(client.RedirectURIs) > maxRedirectURIs:
			return settings, fmt.Errorf("client %q needs between 1 and %d redirect URIs", client.ID, maxRedirectURIs)
		}

		for _, redirectURI := range client.RedirectURIs {
			if err := ValidateRedirectURI(redirectURI); err != nil {
				return settings, fmt.Errorf("client %q: %w", client.ID, err)
			}
		}

		seen[client.ID] = true
		clients = append(clients, client)
	}

	settings.Clients = clients

	if settings.ClientDocumentHosts != nil {
		hosts, err := normalizeDocumentHosts(settings.ClientDocumentHosts)
		if err != nil {
			return settings, err
		}

		settings.ClientDocumentHosts = hosts
	}

	return settings, nil
}

// normalizeDocumentHosts returns host names in lower case, without
// duplicates. Only names are accepted: no scheme, port, path or address, so
// that the list cannot name something inside the network.
func normalizeDocumentHosts(hosts []string) ([]string, error) {
	if len(hosts) > maxDocumentHosts {
		return nil, fmt.Errorf("at most %d hosts can be allowed for client documents", maxDocumentHosts)
	}

	normalized := make([]string, 0, len(hosts))

	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}

		if len(host) > maxDocumentHostLen || !isHostName(host) {
			return nil, fmt.Errorf("%q is not a host name: give the name only, without https://, port or path", host)
		}

		if !slices.Contains(normalized, host) {
			normalized = append(normalized, host)
		}
	}

	return normalized, nil
}

// isHostName accepts DNS names with at least two labels. IP addresses and
// single-label names such as "localhost" are refused.
func isHostName(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}

	allDigits := true

	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z', c == '-':
				allDigits = false
			case c >= '0' && c <= '9':
			default:
				return false
			}
		}
	}

	return !allDigits
}

// cleanClientName makes a name from a client document safe to show: one
// line, bounded, no control characters.
func cleanClientName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}

		return r
	}, name)
	name = strings.TrimSpace(name)

	if runes := []rune(name); len(runes) > maxClientNameLen {
		name = string(runes[:maxClientNameLen])
	}

	return name
}
