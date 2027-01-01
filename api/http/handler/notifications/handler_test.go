package notifications

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/ratelimit"
	"github.com/portainer/portainer/api/internal/testhelpers"
	"github.com/portainer/portainer/api/notifications"

	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/require"
)

func TestHandler(t *testing.T) {
	_, store := datastore.MustNewTestStore(t, true, false)

	service, err := notifications.Open(t.TempDir(), nil, store)
	require.NoError(t, err)
	// Closes the database
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	t.Cleanup(func() { service.Run(ctx) })

	handler := NewHandler(testhelpers.NewTestRequestBouncer(), service, ratelimit.New(1000, 1000, nil))

	request := func(method, path, body, secret string) *httptest.ResponseRecorder {
		t.Helper()

		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if secret != "" {
			r.Header.Set(secretHeader, secret)
		}

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)

		return w
	}

	body := `{
		"email": {"port": 587, "security": "starttls"},
		"webhooks": [{"name": "ops", "enabled": true, "url": "https://example.com/hook", "format": "reference", "events": ["backup.failed"]}],
		"failedSignIns": {"count": 10, "minutes": 5}
	}`
	w := request(http.MethodPut, "/notifications/settings", body, "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	w = request(http.MethodPut, "/notifications/settings", `{}`, "")
	require.Equal(t, http.StatusBadRequest, w.Code)

	w = request(http.MethodGet, "/notifications/settings", "", "")
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), `"secret"`)
	require.NotContains(t, w.Body.String(), `"password"`)

	var settings portainer.NotificationSettings
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &settings))
	webhookPath := "/notifications/webhooks/" + settings.Webhooks[0].ID

	secretOf := func(method string) string {
		t.Helper()

		w := request(method, webhookPath+"/secret", "", "")
		require.Equal(t, http.StatusOK, w.Code)

		var secret secretResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &secret))
		require.NotEmpty(t, secret.Secret)

		return secret.Secret
	}
	secret := secretOf(http.MethodGet)

	service.Publish(notifications.BackupFailed, "failed", nil)
	service.Publish(notifications.UserAwaitingApproval, "waiting", nil)

	// The receiver sees the events of its webhook only
	w = request(http.MethodGet, webhookPath+"/events?after=0", "", secret)
	require.Equal(t, http.StatusOK, w.Code)
	var events []notifications.Event
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &events))
	require.Len(t, events, 1)

	require.Equal(t, http.StatusOK, request(http.MethodGet, webhookPath+"/events/1", "", secret).Code)
	require.Equal(t, http.StatusNotFound, request(http.MethodGet, webhookPath+"/events/2", "", secret).Code)
	require.Equal(t, http.StatusOK, request(http.MethodGet, "/notifications/events/2", "", "").Code)

	for _, wrong := range []string{"", "wrong"} {
		require.Equal(t, http.StatusForbidden, request(http.MethodGet, webhookPath+"/events", "", wrong).Code)
		require.Equal(t, http.StatusForbidden, request(http.MethodGet, webhookPath+"/events/1", "", wrong).Code)
	}
	require.Equal(t, http.StatusForbidden, request(http.MethodGet, "/notifications/webhooks/other/events", "", secret).Code)

	renewed := secretOf(http.MethodPost)
	require.NotEqual(t, secret, renewed)
	require.Equal(t, http.StatusForbidden, request(http.MethodGet, webhookPath+"/events", "", secret).Code)
	require.Equal(t, http.StatusOK, request(http.MethodGet, webhookPath+"/events", "", renewed).Code)
}
