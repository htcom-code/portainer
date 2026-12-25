package publicurl

import (
	"net"
	"net/http"

	"github.com/portainer/portainer/pkg/libhttp"
)

// RequestedHost returns the host the browser asked for: the Host header, which a gateway is expected to
// forward, or X-Forwarded-Host when the request comes from a trusted proxy that sends another Host.
// X-Forwarded-Host from anyone else is ignored: a caller could otherwise choose which address it claims
// to have used.
func RequestedHost(r *http.Request, trustedProxies []*net.IPNet) string {
	if len(trustedProxies) > 0 {
		if peer := libhttp.ParseRequestIP(r.RemoteAddr); peer != nil && libhttp.IsTrustedProxy(peer, trustedProxies) {
			if forwarded := libhttp.LastCommaSeparated(r.Header.Get("X-Forwarded-Host")); forwarded != "" {
				return forwarded
			}
		}
	}

	return r.Host
}

// ForRequest returns the public URL when the request came in through it, and "" otherwise. Portainer
// stays reachable at its own address next to a gateway (and that address is the way back in when the
// public URL is wrong): everything derived from the public URL must only be applied to the requests that
// used it. A gateway that rewrites Host without being declared as trusted proxy is not recognised, and
// its users are handled as on a direct access: wider cookies, but ones that are sent back.
//
// Every handler that derives something from the public URL for a request goes through this function, so
// that they all agree on which requests those are.
func ForRequest(publicURL string, r *http.Request, trustedProxies []*net.IPNet) string {
	if !IsSet(publicURL) || !MatchesHost(publicURL, RequestedHost(r, trustedProxies)) {
		return ""
	}

	return publicURL
}
