package csrf

import (
	"errors"
	"net/http"
)

var (
	errForeignRequestOrigin = errors.New("request has a cross-origin Origin header")
	errInvalidRequestOrigin = errors.New("request has an unparsable Origin header")
)

// CheckOrigin validates the Origin header of a request for endpoints that must
// refuse cross-origin callers on every method, which CrossOriginProtection
// does not do for safe methods. A request without Origin comes from a
// non-browser client and is allowed. Otherwise the origin must be trusted or
// name the host the request was sent to. Case and a default port are ignored.
func (trusted TrustedOrigins) CheckOrigin(r *http.Request) error {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return nil
	}

	scheme, host, ok := splitOrigin(origin)
	if !ok {
		return errInvalidRequestOrigin
	}

	if trusted[originKey(scheme, host)] {
		return nil
	}

	// A page served over http must not reach the https listener of the same host.
	if r.TLS != nil && scheme != "https" {
		return errForeignRequestOrigin
	}

	if host == normalizeHost(r.Host, scheme) {
		return nil
	}

	return errForeignRequestOrigin
}
