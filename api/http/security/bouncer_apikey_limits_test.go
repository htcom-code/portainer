package security

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/apikey"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/jwt"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An API key can expire and can be read-only. Both are enforced by the
// bouncer, for every access level and every route behind it.
func TestBouncer_apiKeyExpiryAndReadOnly(t *testing.T) {
	t.Parallel()

	_, store := datastore.MustNewTestStore(t, true, true)

	admin := &portainer.User{ID: 1, Username: "admin", Role: portainer.AdministratorRole}
	require.NoError(t, store.User().Create(admin))

	jwtService, err := jwt.NewService("1h", store)
	require.NoError(t, err)

	apiKeyService := apikey.NewAPIKeyService(store.APIKeyRepository(), store.User())
	bouncer := NewRequestBouncer(t.Context(), store, jwtService, apiKeyService)

	now := time.Now().Unix()

	newKey := func(options apikey.Options) string {
		raw, _, err := apiKeyService.GenerateApiKey(*admin, "test", options)
		require.NoError(t, err)

		return raw
	}

	plain := newKey(apikey.Options{})
	valid := newKey(apikey.Options{ExpiresAt: now + 3600})
	expired := newKey(apikey.Options{ExpiresAt: now - 1})
	readOnly := newKey(apikey.Options{ReadOnly: true})
	readOnlyExpired := newKey(apikey.Options{ReadOnly: true, ExpiresAt: now - 1})

	var seen *portainer.ScopedTokenData

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = RetrieveScopedTokenData(r)
	})

	accessLevels := map[string]http.Handler{
		"authenticated": bouncer.AuthenticatedAccess(handler),
		"restricted":    bouncer.RestrictedAccess(handler),
		"admin":         bouncer.AdminAccess(handler),
		"team leader":   bouncer.TeamLeaderAccess(handler),
		"kubeconfig":    bouncer.AuthenticatedAccessAllowingKubeconfig(handler),
	}

	tests := []struct {
		name   string
		key    string
		method string
		target string
		want   int
	}{
		{name: "key without limits reads", key: plain, method: http.MethodGet, target: "/api/stacks", want: http.StatusOK},
		{name: "key without limits writes", key: plain, method: http.MethodDelete, target: "/api/stacks/1", want: http.StatusOK},
		{name: "key that has not expired", key: valid, method: http.MethodPost, target: "/api/stacks/1/start", want: http.StatusOK},
		{name: "expired key reads", key: expired, method: http.MethodGet, target: "/api/stacks", want: http.StatusUnauthorized},
		{name: "expired key writes", key: expired, method: http.MethodPost, target: "/api/stacks/1/start", want: http.StatusUnauthorized},
		{name: "expired key on the MCP endpoint", key: expired, method: http.MethodPost, target: "/api/mcp", want: http.StatusUnauthorized},
		{name: "expired read-only key", key: readOnlyExpired, method: http.MethodGet, target: "/api/stacks", want: http.StatusUnauthorized},
		{name: "read-only key reads", key: readOnly, method: http.MethodGet, target: "/api/stacks", want: http.StatusOK},
		{name: "read-only key writes", key: readOnly, method: http.MethodPost, target: "/api/stacks/1/start", want: http.StatusForbidden},
		{name: "read-only key deletes", key: readOnly, method: http.MethodDelete, target: "/api/users/1/tokens/1", want: http.StatusForbidden},
		{name: "read-only key downloads a kubeconfig", key: readOnly, method: http.MethodGet, target: "/api/kubernetes/config", want: http.StatusForbidden},
		{name: "read-only key opens a console", key: readOnly, method: http.MethodGet, target: "/api/websocket/exec?endpointId=1", want: http.StatusForbidden},
		{name: "read-only key attaches through the proxy", key: readOnly, method: http.MethodGet, target: "/api/endpoints/1/docker/containers/a/attach/ws", want: http.StatusForbidden},
		{name: "read-only key execs in a pod", key: readOnly, method: http.MethodGet, target: "/api/endpoints/1/kubernetes/api/v1/namespaces/a/pods/b/exec", want: http.StatusForbidden},
		{name: "read-only key on the MCP endpoint", key: readOnly, method: http.MethodPost, target: "/api/mcp", want: http.StatusOK},
	}

	for _, tt := range tests {
		for level, protected := range accessLevels {
			seen = nil

			r := httptest.NewRequest(tt.method, tt.target, nil)
			r.Header.Set(portainer.APIKeyHeader, tt.key)

			// As behind the routers that strip the prefix.
			r.URL.Path = strings.TrimPrefix(r.URL.Path, "/api")

			rr := httptest.NewRecorder()
			protected.ServeHTTP(rr, r)

			require.Equal(t, tt.want, rr.Code, "%s, %s access: %s", tt.name, level, rr.Body.String())

			if tt.want == http.StatusOK {
				require.NotNil(t, seen)
				assert.Equal(t, tt.key == readOnly, seen.ReadOnly, tt.name)
			} else {
				assert.Nil(t, seen, "%s, %s access: the handler must not run", tt.name, level)
			}

			if tt.want == http.StatusForbidden {
				assert.Contains(t, rr.Body.String(), "This API key is read-only")
			}
		}
	}

	// A key expires while the server runs: the cached key is checked too.
	// Expiry counts whole seconds, so one second could be over at once.
	soon := newKey(apikey.Options{ExpiresAt: time.Now().Unix() + 3})

	request := func() int {
		r := httptest.NewRequest(http.MethodGet, "/api/stacks", nil)
		r.Header.Set(portainer.APIKeyHeader, soon)

		rr := httptest.NewRecorder()
		accessLevels["authenticated"].ServeHTTP(rr, r)

		return rr.Code
	}

	require.Equal(t, http.StatusOK, request())
	require.Eventually(t, func() bool { return request() == http.StatusUnauthorized }, 10*time.Second, 100*time.Millisecond)

	// A session is not an API key: the restrictions do not leak to it.
	token, _, err := jwtService.GenerateToken(&portainer.TokenData{ID: admin.ID, Username: admin.Username, Role: admin.Role})
	require.NoError(t, err)

	r := httptest.NewRequest(http.MethodPost, "/api/stacks/1/start", nil)
	r.Header.Set("Authorization", "Bearer "+token)

	rr := httptest.NewRecorder()
	accessLevels["admin"].ServeHTTP(rr, r)
	require.Equal(t, http.StatusOK, rr.Code)
}

func TestAPIKeyIsExpired(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_000_000, 0)

	assert.False(t, apikey.IsExpired(&portainer.APIKey{}, now), "a key without expiry never expires")
	assert.False(t, apikey.IsExpired(&portainer.APIKey{ExpiresAt: 1_000_001}, now))
	assert.True(t, apikey.IsExpired(&portainer.APIKey{ExpiresAt: 1_000_000}, now), "refused from the timestamp on")
	assert.True(t, apikey.IsExpired(&portainer.APIKey{ExpiresAt: 1}, now))
}
