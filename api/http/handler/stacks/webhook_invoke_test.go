package stacks

import (
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/internal/testhelpers"
	"github.com/portainer/portainer/pkg/fips"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandler_webhookInvoke(t *testing.T) {
	t.Parallel()
	_, store := datastore.MustNewTestStore(t, true, true)

	addOfflineEnvironment(t, store)

	webhookID := newGuidString(t)
	err := store.StackService.Create(&portainer.Stack{
		ID:         1,
		EndpointID: 1,
		CreatedBy:  "author",
		AutoUpdate: &portainer.AutoUpdateSettings{
			Webhook: webhookID,
		},
	})
	require.NoError(t, err)

	h := NewHandler(testhelpers.NewTestRequestBouncer(), nil)
	h.DataStore = store

	t.Run("invalid uuid results in http.StatusBadRequest", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := newRequest("notuuid")
		h.ServeHTTP(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("registered webhook ID in http.StatusNoContent", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := newRequest(webhookID)
		h.ServeHTTP(w, req)
		assert.Equal(t, http.StatusNoContent, w.Code)
	})

	t.Run("unregistered webhook ID in http.StatusNotFound", func(t *testing.T) {
		w := httptest.NewRecorder()
		req := newRequest(newGuidString(t))
		h.ServeHTTP(w, req)
		assert.Equal(t, http.StatusNotFound, w.Code)
	})
}

func TestHandler_webhookInvoke_PrivateNetworksOnly(t *testing.T) {
	t.Parallel()

	_, store := datastore.MustNewTestStore(t, true, true)

	settings, err := store.SettingsService.Settings()
	require.NoError(t, err)
	settings.WebhooksFromPrivateNetworksOnly = true
	require.NoError(t, store.SettingsService.UpdateSettings(settings))

	addOfflineEnvironment(t, store)

	webhookID := newGuidString(t)
	require.NoError(t, store.StackService.Create(&portainer.Stack{ID: 1, EndpointID: 1, CreatedBy: "author", AutoUpdate: &portainer.AutoUpdateSettings{Webhook: webhookID}}))

	h := NewHandler(testhelpers.NewTestRequestBouncer(), nil)
	h.DataStore = store

	call := func(remoteAddr string) int {
		r := newRequest(webhookID)
		r.RemoteAddr = remoteAddr
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)

		return w.Code
	}

	assert.Equal(t, http.StatusForbidden, call("203.0.113.5:1234"))
	assert.Equal(t, http.StatusNoContent, call("192.168.1.20:1234"))
}

// addOfflineEnvironment lets webhook calls through without starting a deployment.
func addOfflineEnvironment(t *testing.T, store *datastore.Store) {
	t.Helper()

	fips.InitFIPS(false)

	require.NoError(t, store.Endpoint().Create(&portainer.Endpoint{ID: 1, Type: portainer.AgentOnDockerEnvironment, URL: "tcp://127.0.0.1:1"}))
	require.NoError(t, store.User().Create(&portainer.User{ID: 1, Username: "author"}))
}

func newGuidString(t *testing.T) string {
	uuid, err := uuid.NewRandom()
	require.NoError(t, err)

	return uuid.String()
}

func newRequest(webhookID string) *http.Request {
	return httptest.NewRequest(http.MethodPost, "/stacks/webhooks/"+webhookID, nil)
}
