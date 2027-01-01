package mcp

import (
	"fmt"
	"sync"
)

// callLimiter bounds the tool calls in progress, per caller and in total. A
// call beyond a limit is refused at once: it does not wait, so it holds
// nothing while others run.
type callLimiter struct {
	mu       sync.Mutex
	inFlight int
	byCaller map[string]int
}

func newCallLimiter() *callLimiter {
	return &callLimiter{byCaller: map[string]int{}}
}

// acquire reserves a slot for the caller and returns the function that frees
// it. The limits come with the call, because the settings can change at any
// time. A nil limiter does not limit.
func (l *callLimiter) acquire(caller string, perCaller, total int) (release func(), err error) {
	if l == nil {
		return func() {}, nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	switch {
	case l.byCaller[caller] >= perCaller:
		return nil, fmt.Errorf("Too many tool calls in progress for this caller (limit %d); wait for one to finish, then try again", perCaller)
	case l.inFlight >= total:
		return nil, fmt.Errorf("Too many tool calls in progress on this server (limit %d); try again shortly", total)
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
