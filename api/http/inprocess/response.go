package inprocess

import (
	"bytes"
	"context"
	"net/http"
	"sync"
)

// responseBuffer is an http.ResponseWriter that keeps the response in memory
// up to a limit. It stays safe to write to after the call has been abandoned
// on a deadline, because the handler goroutine may still be running then.
type responseBuffer struct {
	mu       sync.Mutex
	header   http.Header
	sent     http.Header
	status   int
	body     bytes.Buffer
	limit    int64
	tooLarge bool
	finished bool
	cancel   context.CancelFunc
}

func newResponseBuffer(limit int64, cancel context.CancelFunc) *responseBuffer {
	return &responseBuffer{
		header: make(http.Header),
		limit:  limit,
		cancel: cancel,
	}
}

// Header returns the header map to be sent. As with net/http, changes made
// after the header was written have no effect.
func (w *responseBuffer) Header() http.Header {
	return w.header
}

func (w *responseBuffer) WriteHeader(statusCode int) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.writeHeaderLocked(statusCode)
}

func (w *responseBuffer) writeHeaderLocked(statusCode int) {
	// Informational responses do not end the header phase.
	if w.status != 0 || (statusCode >= 100 && statusCode < 200) {
		return
	}

	w.status = statusCode
	w.sent = w.header.Clone()
}

func (w *responseBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.finished {
		return 0, http.ErrHandlerTimeout
	}

	w.writeHeaderLocked(http.StatusOK)

	if w.tooLarge || int64(w.body.Len())+int64(len(p)) > w.limit {
		// Stop handlers that stream without end: their context is cancelled
		// and every further write fails.
		if !w.tooLarge {
			// Fill up to the limit, for a caller that accepts the beginning.
			w.body.Write(p[:max(0, w.limit-int64(w.body.Len()))])
		}

		w.tooLarge = true
		w.cancel()

		return 0, ErrResponseTooLarge
	}

	return w.body.Write(p)
}

// Flush lets streaming handlers run; the response is delivered as a whole.
func (w *responseBuffer) Flush() {}

// finish closes the buffer: later writes fail. With completed set, the handler
// has returned and the response is collected; a handler that returned without
// writing anything produced an empty 200, as in net/http. Without it the
// handler may still be running, so its header map is left alone.
func (w *responseBuffer) finish(completed bool) (resp *Response, tooLarge bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.finished = true

	if !completed || w.tooLarge {
		return nil, w.tooLarge
	}

	w.writeHeaderLocked(http.StatusOK)

	return &Response{
		StatusCode: w.status,
		Header:     w.sent,
		Body:       w.body.Bytes(),
	}, false
}

// partial returns what was collected of a response that exceeded the limit. It
// is only meaningful after finish, when nothing is written anymore.
func (w *responseBuffer) partial() *Response {
	w.mu.Lock()
	defer w.mu.Unlock()

	return &Response{StatusCode: w.status, Header: w.sent, Body: w.body.Bytes(), Partial: true}
}
