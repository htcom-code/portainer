package mcpoauth

import (
	"net"
	"net/http"

	"github.com/portainer/portainer/api/http/ratelimit"
	"github.com/portainer/portainer/api/mcpoauth"
)

// Limits bound what one client address may ask of the endpoints that need
// no session. Zero values mean the defaults.
type Limits struct {
	// TrustedProxies are the proxies whose forwarding headers name the
	// client. Without them every client behind a gateway has the gateway's
	// address and they share one budget.
	TrustedProxies []*net.IPNet
	// PerSecond and Burst apply to discovery and authorization together.
	PerSecond float64
	Burst     float64
	// TokenPerSecond and TokenBurst apply to the token and revocation
	// endpoints together.
	TokenPerSecond float64
	TokenBurst     float64
}

const (
	defaultPerSecond      = 10
	defaultBurst          = 40
	defaultTokenPerSecond = 5
	defaultTokenBurst     = 20
)

func (l Limits) withDefaults() Limits {
	if l.PerSecond <= 0 {
		l.PerSecond = defaultPerSecond
	}

	if l.Burst <= 0 {
		l.Burst = defaultBurst
	}

	if l.TokenPerSecond <= 0 {
		l.TokenPerSecond = defaultTokenPerSecond
	}

	if l.TokenBurst <= 0 {
		l.TokenBurst = defaultTokenBurst
	}

	return l
}

func limitRate(limiter *ratelimit.Limiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !limiter.Allow(w, r) {
			writeJSON(w, http.StatusTooManyRequests, mcpoauth.TokenError{
				Code:        "temporarily_unavailable",
				Description: "Too many requests from this address. Try again after the time given in Retry-After.",
			})

			return
		}

		next.ServeHTTP(w, r)
	})
}
