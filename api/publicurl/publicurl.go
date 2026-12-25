// Package publicurl is the one place that knows the address users reach Portainer at.
//
// The server cannot derive that address from a request: behind a gateway it sees neither the public
// host nor the path prefix the gateway strips, and forwarded headers can be forged. An administrator
// therefore states it once in the settings (Settings.PublicURL), and everything that must emit an
// absolute URL or scope a cookie goes through this package: OAuth redirect and logout return URLs,
// cookie paths, and later the MCP endpoint URL and the OAuth issuer.
//
// An empty public URL means "not configured": every function then answers what Portainer did before
// the setting existed.
package publicurl

import (
	"errors"
	"net/url"
	"strings"
)

// Normalize validates a public URL received from an administrator and returns its canonical form:
// scheme and host in lower case, an optional path, no trailing slash. An empty value stays empty.
func Normalize(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("the public URL is not a valid URL")
	}

	if u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("the public URL must start with https:// or http://")
	}

	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("the public URL must have a host")
	}

	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("the public URL must only hold a scheme, a host and an optional path")
	}

	path := strings.TrimRight(u.EscapedPath(), "/")

	// The path ends up in the Path attribute of cookies and in redirections: keep it to plain segments
	for segment := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if path == "" {
			break
		}

		if segment == "" || segment == "." || segment == ".." || strings.ContainsAny(segment, ";,%\\ ") {
			return "", errors.New("the path of the public URL must be made of plain segments")
		}
	}

	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + path, nil
}

// IsSet tells whether a public URL is configured
func IsSet(publicURL string) bool {
	return publicURL != ""
}

// IsHTTPS tells whether users reach Portainer over HTTPS, as far as the public URL says
func IsHTTPS(publicURL string) bool {
	return strings.HasPrefix(publicURL, "https://")
}

// Path returns the path users reach Portainer under, without trailing slash: "" at the root of the host
// (or when no public URL is configured), "/portainer" under a sub-path.
func Path(publicURL string) string {
	u, err := url.Parse(publicURL)
	if err != nil {
		return ""
	}

	return strings.TrimRight(u.EscapedPath(), "/")
}

// CookiePath returns the Path attribute that scopes a cookie to Portainer, optionally to a part of it:
// CookiePath(u) is "/" or "/portainer", CookiePath(u, "api/auth/oauth") is "/portainer/api/auth/oauth".
func CookiePath(publicURL string, elements ...string) string {
	segments := []string{Path(publicURL)}

	for _, element := range elements {
		if element = strings.Trim(element, "/"); element != "" {
			segments = append(segments, element)
		}
	}

	if path := strings.Join(segments, "/"); path != "" {
		return path
	}

	return "/"
}

// Resolve returns the absolute URL of a location inside Portainer: Resolve(u, "api/mcp") is
// "https://gateway.example.com/portainer/api/mcp", Resolve(u, "") is the root of the application with
// its trailing slash. It returns "" when no public URL is configured: there is no way to guess one.
func Resolve(publicURL string, location string) string {
	if !IsSet(publicURL) {
		return ""
	}

	return publicURL + "/" + strings.TrimLeft(location, "/")
}
