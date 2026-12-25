package mcpoauth

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/portainer/portainer/api/mcpoauth"
	"github.com/portainer/portainer/pkg/libhttp"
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

	maxLimitedAddresses = 50000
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

// rateLimiter is a token bucket per client address. A request over the rate
// is answered 429 with Retry-After and nothing else follows from it.
//
// Nobody is banned. The limiter that guards the login bans an address for an
// hour, which is right for password guessing; here it would let one client
// behind a gateway, or one tab that reloads, lock every other client of that
// address out of signing in and, worse, out of refreshing, so that working
// connections would drop.
type rateLimiter struct {
	perSecond      float64
	burst          float64
	trustedProxies []*net.IPNet
	now            func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	seen   time.Time
}

func newRateLimiter(perSecond, burst float64, trustedProxies []*net.IPNet) *rateLimiter {
	return &rateLimiter{
		perSecond:      perSecond,
		burst:          burst,
		trustedProxies: trustedProxies,
		now:            time.Now,
		buckets:        map[string]*bucket{},
	}
}

// allow takes one request from the budget of an address, or tells how long
// to wait for the next one.
func (l *rateLimiter) allow(address string) (bool, time.Duration) {
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[address]
	if !ok {
		if len(l.buckets) >= maxLimitedAddresses {
			// Forget the addresses whose budget is full again: they are
			// indistinguishable from addresses never seen.
			for key, other := range l.buckets {
				if other.tokens+now.Sub(other.seen).Seconds()*l.perSecond >= l.burst {
					delete(l.buckets, key)
				}
			}
		}

		if len(l.buckets) >= maxLimitedAddresses {
			// More addresses than can be told apart are all over their
			// rate at this moment: the rest share one budget.
			address = ""
		}

		if b, ok = l.buckets[address]; !ok {
			b = &bucket{tokens: l.burst, seen: now}
			l.buckets[address] = b
		}
	}

	b.tokens = math.Min(l.burst, b.tokens+now.Sub(b.seen).Seconds()*l.perSecond)
	b.seen = now

	if b.tokens < 1 {
		return false, time.Duration((1 - b.tokens) / l.perSecond * float64(time.Second))
	}

	b.tokens--

	return true, 0
}

func (l *rateLimiter) limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok, wait := l.allow(libhttp.ClientIP(r, l.trustedProxies))
		if !ok {
			seconds := int(math.Ceil(wait.Seconds()))

			w.Header().Set("Retry-After", strconv.Itoa(max(seconds, 1)))
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusTooManyRequests, mcpoauth.TokenError{
				Code:        "temporarily_unavailable",
				Description: "Too many requests from this address. Try again after the time given in Retry-After.",
			})

			return
		}

		next.ServeHTTP(w, r)
	})
}
