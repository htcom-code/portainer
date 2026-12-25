package mcp

import (
	"fmt"
	"sync"
)

const (
	// maxCallsPerCaller is how many tool calls one user may have in progress,
	// with whatever credentials: a user can create API keys, so a limit per
	// key would be no limit. It leaves most of the slots to others.
	maxCallsPerCaller = 3
	// maxCallsInProgress is how many tool calls may be in progress in all.
	// A call can hold a response of several megabytes and its decoded form
	// while it is shaped, so the number in progress bounds the memory the
	// endpoint can take from the server.
	maxCallsInProgress = 8
)

// callLimiter bounds the tool calls in progress, per caller and in total. A
// call beyond a limit is refused at once: it does not wait, so it holds
// nothing while others run.
type callLimiter struct {
	mu        sync.Mutex
	perCaller int
	total     int
	inFlight  int
	byCaller  map[string]int
}

func newCallLimiter(perCaller, total int) *callLimiter {
	return &callLimiter{perCaller: perCaller, total: total, byCaller: map[string]int{}}
}

// acquire reserves a slot for the caller and returns the function that frees
// it. A nil limiter does not limit.
func (l *callLimiter) acquire(caller string) (release func(), err error) {
	if l == nil {
		return func() {}, nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	switch {
	case l.byCaller[caller] >= l.perCaller:
		return nil, fmt.Errorf("Too many tool calls in progress for this caller (limit %d); wait for one to finish, then try again", l.perCaller)
	case l.inFlight >= l.total:
		return nil, fmt.Errorf("Too many tool calls in progress on this server (limit %d); try again shortly", l.total)
	}

	l.inFlight++
	l.byCaller[caller]++

	var once sync.Once

	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()

			l.inFlight--

			if l.byCaller[caller]--; l.byCaller[caller] == 0 {
				delete(l.byCaller, caller)
			}
		})
	}, nil
}
