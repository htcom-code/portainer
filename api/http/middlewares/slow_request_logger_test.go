package middlewares

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The slow request log is written at debug level. What an OAuth redirection
// carries in its query must not end up there.
func TestLoggedURL(t *testing.T) {
	t.Parallel()

	for target, logged := range map[string]string{
		"/api/oauth/consent?request=SEALED":                           "/api/oauth/consent?(query not logged)",
		"/api/oauth/authorize?client_id=x&state=STATE&code_challenge": "/api/oauth/authorize?(query not logged)",
		"/api/auth/oauth/login?provider=sso":                          "/api/auth/oauth/login?(query not logged)",
		"/.well-known/oauth-authorization-server/api/oauth?x=1":       "/.well-known/oauth-authorization-server/api/oauth?(query not logged)",
		"/?code=CODE&state=STATE":                                     "/?(query not logged)",
		"/api/websocket/exec?token=JWT&id=1":                          "/api/websocket/exec?(query not logged)",
		"/api/oauth/grants":                                           "/api/oauth/grants",
		"/api/endpoints?start=0&limit=10":                             "/api/endpoints?start=0&limit=10",
		"/api/stacks/3":                                               "/api/stacks/3",
	} {
		got := loggedURL(httptest.NewRequest(http.MethodGet, target, nil))

		assert.Equal(t, logged, got, target)
		assert.NotContains(t, got, "SEALED")
		assert.NotContains(t, got, "STATE")
		assert.NotContains(t, got, "CODE")
		assert.NotContains(t, got, "JWT")
	}
}
