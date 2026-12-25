package offlinegate

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// reentrantChain builds a gated handler chain in which a POST to outerPath
// performs a POST to /api/inner through the same chain, the way the MCP
// endpoint executes API operations. The outer handler reports that it is
// running on entered and waits for proceed before making the inner call; it
// answers with the status of the inner call.
func reentrantChain(o *OfflineGate, timeout time.Duration, outerPath string, entered chan<- struct{}, proceed <-chan struct{}) http.Handler {
	var chain http.Handler

	mux := http.NewServeMux()

	mux.HandleFunc("/api/inner", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc(outerPath, func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-proceed

		inner := httptest.NewRecorder()
		chain.ServeHTTP(inner, httptest.NewRequest(http.MethodPost, "/api/inner", nil))

		w.WriteHeader(inner.Code)
	})

	chain = o.WaitingMiddleware(timeout, mux)

	return chain
}

// Documents why the MCP endpoint must not hold the gate: a gated request that
// re-enters the chain while a backup waits for the gate cannot make progress.
// The lock prefers writers, so the inner request queues behind the backup,
// the backup waits for the outer request and the outer request waits for the
// inner one. Only the gate timeout breaks the cycle, by failing the inner call.
func Test_waitingMiddleware_nestedRequestStallsBehindWaitingWriter(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const timeout = time.Minute

		o := NewOfflineGate()
		entered := make(chan struct{})
		proceed := make(chan struct{})
		chain := reentrantChain(o, timeout, "/api/gated", entered, proceed)

		outer := httptest.NewRecorder()
		outerDone := make(chan struct{})

		go func() {
			defer close(outerDone)
			chain.ServeHTTP(outer, httptest.NewRequest(http.MethodPost, "/api/gated", nil))
		}()

		<-entered

		backupLocked := false
		backupDone := make(chan struct{})

		go func() {
			defer close(backupDone)

			unlock := o.Lock()
			backupLocked = true
			unlock()
		}()

		// The backup now waits for the outer request to release the gate.
		synctest.Wait()
		require.False(t, backupLocked)

		start := time.Now()
		close(proceed)
		<-outerDone

		assert.Equal(t, http.StatusRequestTimeout, outer.Code, "the inner call can only fail on the gate timeout")
		assert.Equal(t, timeout, time.Since(start), "the request and the backup were stalled for the whole gate timeout")

		<-backupDone
		assert.True(t, backupLocked)
	})
}

// The MCP endpoint is not gated itself; only its inner calls are. A backup
// that arrives while an MCP request is in flight therefore gets the gate at
// once, and the inner call simply waits for the backup to finish.
func Test_waitingMiddleware_mcpRequestDoesNotHoldTheGate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const backupDuration = 10 * time.Second

		o := NewOfflineGate()
		entered := make(chan struct{})
		proceed := make(chan struct{})
		chain := reentrantChain(o, time.Minute, "/api/mcp", entered, proceed)

		outer := httptest.NewRecorder()
		outerDone := make(chan struct{})

		go func() {
			defer close(outerDone)
			chain.ServeHTTP(outer, httptest.NewRequest(http.MethodPost, "/api/mcp", nil))
		}()

		<-entered

		backupLocked := false
		backupDone := make(chan struct{})

		go func() {
			defer close(backupDone)

			unlock := o.Lock()
			backupLocked = true

			time.Sleep(backupDuration)
			unlock()
		}()

		synctest.Wait()
		require.True(t, backupLocked, "the backup must not wait for the MCP request")

		start := time.Now()
		close(proceed)
		<-outerDone

		assert.Equal(t, http.StatusNoContent, outer.Code)
		assert.Equal(t, backupDuration, time.Since(start), "the inner call waited for the backup and nothing else")

		<-backupDone
	})
}

// Without a backup in sight the inner call of an MCP request is gated like any
// other mutating request.
func Test_waitingMiddleware_mcpInnerCallIsGated(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		o := NewOfflineGate()
		unlock := o.Lock()

		entered := make(chan struct{}, 1)
		proceed := make(chan struct{})
		close(proceed)

		chain := reentrantChain(o, time.Second, "/api/mcp", entered, proceed)

		outer := httptest.NewRecorder()
		chain.ServeHTTP(outer, httptest.NewRequest(http.MethodPost, "/api/mcp", nil))

		assert.Equal(t, http.StatusRequestTimeout, outer.Code)

		unlock()
	})
}
