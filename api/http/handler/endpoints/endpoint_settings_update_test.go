package endpoints

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/internal/testhelpers"

	"github.com/stretchr/testify/require"
)

func TestEndpointSettingsUpdate_imagePolicy(t *testing.T) {
	t.Parallel()

	_, store := datastore.MustNewTestStore(t, true, false)
	require.NoError(t, store.Endpoint().Create(&portainer.Endpoint{ID: 1, Name: "production"}))

	service, err := audit.Open(t.TempDir(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.Close()) })

	h := NewHandler(testhelpers.NewTestRequestBouncer())
	h.DataStore = store

	f := func(body string, status int, expected portainer.ImagePolicy, event string) {
		t.Helper()

		before, _, err := service.ActivityLogs(audit.ActivityLogQuery{})
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodPut, "/endpoints/1/settings", strings.NewReader(body))
		ctx, _ := audit.WithRequest(r.Context(), service, func(*audit.ActivityLog) bool { return true })
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(ctx))
		require.Equal(t, status, w.Code, w.Body.String())

		endpoint, err := store.Endpoint().Endpoint(1)
		require.NoError(t, err)
		require.Equal(t, expected, endpoint.SecuritySettings.ImagePolicy)

		logs, _, err := service.ActivityLogs(audit.ActivityLogQuery{})
		require.NoError(t, err)

		if event == "" {
			require.Len(t, logs, len(before))

			return
		}

		require.Len(t, logs, len(before)+1)
		require.Equal(t, event, logs[len(before)].Action)
		require.Equal(t, "production", logs[len(before)].Context)
	}

	warn := portainer.ImagePolicy{Mode: portainer.ImagePolicyWarn, AllowedSources: []string{"registry.example.com/team"}}

	f(`{}`, http.StatusOK, portainer.ImagePolicy{}, "")
	// The screen sends it with every change of another setting
	f(`{"imagePolicy":{"mode":"off","allowedSources":[]}}`, http.StatusOK, portainer.ImagePolicy{Mode: portainer.ImagePolicyOff}, "")
	f(`{"imagePolicy":{"mode":"warn","allowedSources":["Registry.example.com/team/"]}}`, http.StatusOK, warn, "Image policy set to warn, allowed sources: registry.example.com/team")
	f(`{"imagePolicy":{"mode":"warn","allowedSources":["registry.example.com/team"]}}`, http.StatusOK, warn, "")
	f(`{"allowStackManagementForRegularUsers":true}`, http.StatusOK, warn, "")
	f(`{"imagePolicy":{"mode":"block","allowedSources":[]}}`, http.StatusBadRequest, warn, "")
	f(`{"imagePolicy":{"mode":"block","allowedSources":["nginx"]}}`, http.StatusBadRequest, warn, "")
}
