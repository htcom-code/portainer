// Package ratelimit bounds how many requests one client address may send.
package ratelimit

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/portainer/portainer/pkg/libhttp"
)

const maxLimitedAddresses = 50000

// Limiter is a token bucket per client address. A request over the rate
// is to be answered 429 with Retry-After and nothing else follows from it.
//
// Nobody is banned. The limiter that guards the login bans an address for an
// hour, which is right for password guessing; elsewhere it would let one client
// behind a gateway, or one tab that reloads, lock every other client of that
// address out, such as working connections out of refreshing their token.
type Limiter struct {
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

// New creates a limiter that lets an address send burst requests at once and
// perSecond requests per second after that. trustedProxies are the proxies whose
// forwarding headers name the client.
func New(perSecond, burst float64, trustedProxies []*net.IPNet) *Limiter {
	return &Limiter{
		perSecond:      perSecond,
		burst:          burst,
		trustedProxies: trustedProxies,
		now:            time.Now,
		buckets:        map[string]*bucket{},
	}
}

// allow takes one request from the budget of an address, or tells how long
// to wait for the next one.
func (l *Limiter) allow(address string) (bool, time.Duration) {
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

// Allow takes one request from the budget of the client of r. If there is none left, it
// sets Retry-After on the response, which the caller has to send with status 429. A nil
// limiter allows everything.
func (l *Limiter) Allow(w http.ResponseWriter, r *http.Request) bool {
	if l == nil {
		return true
	}

	ok, wait := l.allow(libhttp.ClientIP(r, l.trustedProxies))
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(max(int(math.Ceil(wait.Seconds())), 1)))
		w.Header().Set("Cache-Control", "no-store")
	}

	return ok
}
