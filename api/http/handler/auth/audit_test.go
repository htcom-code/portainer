package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/http/proxy/factory/kubernetes"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/testhelpers"

	"github.com/stretchr/testify/require"
)

func newAuditService(t *testing.T) *audit.Service {
	t.Helper()

	service, err := audit.Open(t.TempDir(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.Close()) })

	return service
}

func recorded(t *testing.T, service *audit.Service) []audit.AuthLog {
	t.Helper()

	logs, _, err := service.AuthLogs(audit.AuthLogQuery{})
	require.NoError(t, err)

	for i := range logs {
		require.NotZero(t, logs[i].Timestamp)
		logs[i].Timestamp = 0
	}

	return logs
}

func TestAudit_PasswordLogin(t *testing.T) {
	t.Parallel()

	const password = "a-long-enough-password"

	base, dataStore := newOAuthTestHandler(t, stubOAuthService{})
	hash, err := base.CryptoService.Hash(password)
	require.NoError(t, err)
	changeUser(t, dataStore, 1, func(user *portainer.User) { user.Password = hash })
	admin := getUser(t, dataStore, 1)
	changeSettings(t, dataStore, func(settings *portainer.Settings) {
		settings.AuthenticationMethod = portainer.AuthenticationInternal
	})

	h := NewHandler(testhelpers.NewTestRequestBouncer(), security.NewRateLimiter(100, time.Second, time.Hour, nil), base.passwordStrengthChecker, base.KubernetesClientFactory)
	h.DataStore = dataStore
	h.CryptoService = base.CryptoService
	h.JWTService = base.JWTService
	h.AuditService = newAuditService(t)

	login := func(username, pass string) int {
		payload, err := json.Marshal(authenticatePayload{Username: username, Password: pass})
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodPost, "/auth", bytes.NewReader(payload))
		r.RemoteAddr = "192.0.2.10:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)

		return w.Code
	}

	require.Equal(t, http.StatusOK, login(admin.Username, password))
	require.Equal(t, http.StatusUnprocessableEntity, login(admin.Username, "wrong"))
	require.Equal(t, http.StatusUnprocessableEntity, login("my-secret-password", "wrong"))
	require.Equal(t, http.StatusBadRequest, login("", ""))

	require.Equal(t, []audit.AuthLog{
		{ID: 1, Type: audit.AuthSuccess, Context: portainer.AuthenticationInternal, UserID: admin.ID, Username: admin.Username, Origin: "192.0.2.10"},
		{ID: 2, Type: audit.AuthFailure, Context: portainer.AuthenticationInternal, UserID: admin.ID, Username: admin.Username, Origin: "192.0.2.10"},
		// The name is left out: it may be a password
		{ID: 3, Type: audit.AuthFailure, Context: portainer.AuthenticationInternal, Origin: "192.0.2.10"},
	}, recorded(t, h.AuditService))
}

func TestAudit_Logout(t *testing.T) {
	t.Parallel()

	base, dataStore := newOAuthTestHandler(t, stubOAuthService{})

	h := NewHandler(NewMockBouncer(), nil, nil, nil)
	h.DataStore = dataStore
	h.KubernetesTokenCacheManager = kubernetes.NewTokenCacheManager()
	h.KubernetesClientFactory = base.KubernetesClientFactory
	h.AuditService = newAuditService(t)

	r := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	r.RemoteAddr = "192.0.2.10:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	require.Equal(t, http.StatusNoContent, w.Code)

	require.Equal(t, []audit.AuthLog{
		{ID: 1, Type: audit.Logout, UserID: 1, Username: "testuser", Origin: "192.0.2.10"},
	}, recorded(t, h.AuditService))
}
