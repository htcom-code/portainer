package middlewares

import (
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func WithSlowRequestsLogger(next http.Handler) http.Handler {
	if zerolog.GlobalLevel() > zerolog.DebugLevel {
		return next
	}

	burstSampler := &zerolog.BurstSampler{
		Burst:  1,
		Period: time.Minute,
	}

	log := log.With().Logger().Sample(burstSampler)

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t0 := time.Now()

		next.ServeHTTP(w, req)

		if d := time.Since(t0); d > 100*time.Millisecond {
			log.Debug().
				Dur("elapsed_ms", d).
				Str("method", req.Method).
				Str("url", loggedURL(req)).
				Msg("slow request")
		}
	})
}

// oauthPathMarkers are in the path of the routes of the OAuth sign-in to the
// MCP endpoint (api/mcpoauth) and of the OAuth login (api/oauth).
var oauthPathMarkers = []string{"/oauth/", "/.well-known/oauth-"}

// secretQueryParameters name what an OAuth redirection carries, wherever it
// arrives: the provider sends the browser back to the root of the application
// with a code and a state.
var secretQueryParameters = []string{"code", "state", "request", "token", "access_token", "refresh_token"}

// loggedURL is the address of a request as it is written to the log. The
// query of an OAuth route can hold a state, an authorization code or a
// sealed authorization request: such a query is not logged.
func loggedURL(req *http.Request) string {
	if req.URL.RawQuery == "" {
		return req.URL.String()
	}

	secret := false

	for _, marker := range oauthPathMarkers {
		secret = secret || strings.Contains(req.URL.Path, marker)
	}

	query := req.URL.Query()
	for _, name := range secretQueryParameters {
		secret = secret || query.Has(name)
	}

	if secret {
		return req.URL.Path + "?(query not logged)"
	}

	return req.URL.String()
}
