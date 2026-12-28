package backup

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/portainer/portainer/api/backup/s3"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/testhelpers"
	"github.com/portainer/portainer/api/scheduler"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestS3Settings_neverReturnsSecrets(t *testing.T) {
	t.Parallel()
	_, store := datastore.MustNewTestStore(t, true, false)

	h := NewHandler(testhelpers.NewTestRequestBouncer(), store, offlinegate.NewOfflineGate(), t.TempDir(), func() {}, nil)
	h.S3BackupService = s3.NewService(t.Context(), store, h.gate, h.filestorePath, scheduler.NewScheduler(t.Context()))

	call := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		h.ServeHTTP(w, r.WithContext(security.StoreRestrictedRequestContext(r, &security.RestrictedRequestContext{IsAdmin: true})))

		return w
	}

	w := call(http.MethodGet, "/backup/s3/settings", "")
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"hasPassword":false`)

	w = call(http.MethodPost, "/backup/s3/settings", `{"bucketName":"backups","accessKeyID":"key","secretAccessKey":"the-secret","password":"the-long-password"}`)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	w = call(http.MethodGet, "/backup/s3/settings", "")
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"hasPassword":true`)
	assert.Contains(t, w.Body.String(), `"hasSecretAccessKey":true`)
	assert.NotContains(t, w.Body.String(), "the-secret")
	assert.NotContains(t, w.Body.String(), "the-long-password")

	w = call(http.MethodPost, "/backup/s3/settings", `{"bucketName":""}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	w = call(http.MethodGet, "/backup/s3/status", "")
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"Failed":false`)
}
