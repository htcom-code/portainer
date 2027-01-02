package audit

import (
	"context"
	"slices"
	"sync"
)

type requestKey struct{}

// Request is what a request adds to the activity log and to its response while it runs.
type Request struct {
	service *Service
	// identify fills in who makes the request. It returns false if nobody is known.
	identify func(entry *ActivityLog) bool

	mu       sync.Mutex
	warnings []string
}

// WithRequest lets RecordEvent and Warn work with the returned context.
func WithRequest(ctx context.Context, service *Service, identify func(entry *ActivityLog) bool) (context.Context, *Request) {
	request := &Request{service: service, identify: identify}

	return context.WithValue(ctx, requestKey{}, request), request
}

// Warnings returns the warnings so far, each of them once.
func (r *Request) Warnings() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return slices.Clone(r.warnings)
}

// Warn adds a warning for the user to the response of the request that ctx belongs to.
// It is lost if the response has already started.
func Warn(ctx context.Context, warning string) {
	request, ok := ctx.Value(requestKey{}).(*Request)
	if !ok {
		return
	}

	request.mu.Lock()
	defer request.mu.Unlock()

	if !slices.Contains(request.warnings, warning) {
		request.warnings = append(request.warnings, warning)
	}
}

// RecordEvent records something that happens within a request or an automatic deployment,
// besides the entry of the request itself. It does nothing if ctx belongs to neither.
func RecordEvent(ctx context.Context, entry ActivityLog) {
	if _, ok := ctx.Value(automationKey{}).(automation); ok {
		RecordAutomation(ctx, entry)

		return
	}

	if request, ok := ctx.Value(requestKey{}).(*Request); ok && request.identify(&entry) {
		request.service.RecordActivity(entry)
	}
}
