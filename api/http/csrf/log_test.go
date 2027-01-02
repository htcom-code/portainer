package csrf

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The query of a refused request is not logged: it can hold what only the
// user may see, such as the sealed authorization request of an MCP client.
//
// Not parallel: it replaces the global logger.
func TestWithProtect_doesNotLogTheQuery(t *testing.T) { //nolint:paralleltest
	var output bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(&output)

	t.Cleanup(func() { log.Logger = previous })

	handler, err := WithProtect(okHandler, nil)
	require.NoError(t, err)

	for name, prepare := range map[string]func(*http.Request){
		"websocket upgrade": func(r *http.Request) {
			r.Method = http.MethodGet
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Origin", "https://evil.example")
		},
		"no origin":          func(*http.Request) {},
		"cross-site request": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
	} {
		output.Reset()

		r := httptest.NewRequest(http.MethodPost, "/api/oauth/consent?request=sealed-value", nil)
		r.AddCookie(&http.Cookie{Name: portainer.AuthCookieKey, Value: "some-token"})
		prepare(r)

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)

		require.Equal(t, http.StatusForbidden, w.Code, name)
		assert.Contains(t, output.String(), "/api/oauth/consent", name)
		assert.NotContains(t, output.String(), "sealed-value", name)
	}
}
