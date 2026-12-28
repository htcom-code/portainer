package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLimiter(t *testing.T) {
	t.Parallel()

	now := time.Now()
	limiter := New(2, 3, nil)
	limiter.now = func() time.Time { return now }

	call := func(address string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.RemoteAddr = address + ":1234"
		w := httptest.NewRecorder()
		if !limiter.Allow(w, r) {
			w.WriteHeader(http.StatusTooManyRequests)
		}

		return w
	}

	for range 3 {
		require.Equal(t, http.StatusOK, call("203.0.113.5").Code)
	}

	refused := call("203.0.113.5")
	require.Equal(t, http.StatusTooManyRequests, refused.Code)
	require.Equal(t, "1", refused.Header().Get("Retry-After"))

	// Another address has a budget of its own
	require.Equal(t, http.StatusOK, call("203.0.113.6").Code)

	now = now.Add(500 * time.Millisecond)
	require.Equal(t, http.StatusOK, call("203.0.113.5").Code)
	require.Equal(t, http.StatusTooManyRequests, call("203.0.113.5").Code)

	limiter = nil
	require.Equal(t, http.StatusOK, call("203.0.113.5").Code)
}
