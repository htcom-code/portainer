package backup

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/adminmonitor"
	operations "github.com/portainer/portainer/api/backup"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/portainer/portainer/api/http/security/setuptoken"
	"github.com/portainer/portainer/api/internal/testhelpers"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

// databaseStore is a test datastore whose backup holds a real database, because
// restore refuses an archive without one.
type databaseStore struct {
	dataservices.DataStore
	database []byte
}

func (s databaseStore) BackupTo(w io.Writer) error {
	_, err := w.Write(s.database)
	return err
}

func withDatabase(t *testing.T, store dataservices.DataStore) dataservices.DataStore {
	t.Helper()

	path := filesystem.JoinPaths(t.TempDir(), "portainer.db")
	db, err := bolt.Open(path, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	database, err := os.ReadFile(path)
	require.NoError(t, err)

	return databaseStore{DataStore: store, database: database}
}

func Test_restoreArchive_usingCombinationOfPasswords(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		backupPassword  string
		restorePassword string
		fails           bool
	}{
		{
			name:            "empty password to both encrypt and decrypt",
			backupPassword:  "",
			restorePassword: "",
			fails:           false,
		},
		{
			name:            "same password to encrypt and decrypt",
			backupPassword:  "secret",
			restorePassword: "secret",
			fails:           false,
		},
		{
			name:            "different passwords to encrypt and decrypt",
			backupPassword:  "secret",
			restorePassword: "terces",
			fails:           true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			datastore := withDatabase(t, testhelpers.NewDatastore(
				testhelpers.WithUsers([]portainer.User{}),
				testhelpers.WithEdgeJobs([]portainer.EdgeJob{}),
			))
			adminMonitor := adminmonitor.New(time.Hour, datastore)

			h := NewHandler(
				testhelpers.NewTestRequestBouncer(),
				datastore,
				offlinegate.NewOfflineGate(),
				prepareFilestorePath(t),
				func() {},
				adminMonitor,
			)

			// backup
			archive := backup(t, h, test.backupPassword)

			// restore
			w := httptest.NewRecorder()
			r := prepareMultipartRequest(t, test.restorePassword, archive)

			restoreErr := h.restore(w, r)
			assert.Equal(t, test.fails, restoreErr != nil, "Didn't meet expectation of failing restore handler")
		})
	}
}

func Test_restoreArchive_shouldFailIfSystemWasAlreadyInitialized(t *testing.T) {
	t.Parallel()
	admin := portainer.User{
		Role: portainer.AdministratorRole,
	}
	datastore := testhelpers.NewDatastore(
		testhelpers.WithUsers([]portainer.User{admin}),
		testhelpers.WithEdgeJobs([]portainer.EdgeJob{}),
	)
	adminMonitor := adminmonitor.New(time.Hour, datastore)

	h := NewHandler(testhelpers.NewTestRequestBouncer(),
		datastore,
		offlinegate.NewOfflineGate(),
		prepareFilestorePath(t),
		func() {},
		adminMonitor,
	)

	// backup
	archive := backup(t, h, "password")

	// restore
	w := httptest.NewRecorder()
	r := prepareMultipartRequest(t, "password", archive)

	restoreErr := h.restore(w, r)
	assert.NotNil(t, restoreErr, "Should fail, because system it already initialized")
	assert.Equal(t, "Cannot restore already initialized instance", restoreErr.Message, "Should fail with certain error")
}

func backup(t *testing.T, h *Handler, password string) []byte {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(fmt.Sprintf(`{"password":"%s"}`, password)))
	w := httptest.NewRecorder()

	backupErr := h.backup(w, r)
	assert.Nil(t, backupErr, "Backup should not fail")

	response := w.Result()
	archive, err := io.ReadAll(response.Body)
	require.NoError(t, err)

	err = response.Body.Close()
	require.NoError(t, err)

	return archive
}

func Test_restore_setupTokenGate(t *testing.T) {
	t.Parallel()
	datastore := withDatabase(t, testhelpers.NewDatastore(
		testhelpers.WithUsers([]portainer.User{}),
		testhelpers.WithEdgeJobs([]portainer.EdgeJob{}),
	))
	adminMonitor := adminmonitor.New(time.Hour, datastore)
	h := NewHandler(
		testhelpers.NewTestRequestBouncer(),
		datastore,
		offlinegate.NewOfflineGate(),
		prepareFilestorePath(t),
		func() {},
		adminMonitor,
	)
	h.SetupToken = "secret-token"

	t.Run("403 without token header", func(t *testing.T) {
		err := h.restore(httptest.NewRecorder(), prepareMultipartRequest(t, "", []byte("x")))
		require.Error(t, err)
		assert.Equal(t, http.StatusForbidden, err.StatusCode)
	})

	t.Run("403 with wrong token", func(t *testing.T) {
		r := prepareMultipartRequest(t, "", []byte("x"))
		r.Header.Set(setuptoken.HeaderName, "wrong")
		err := h.restore(httptest.NewRecorder(), r)
		require.Error(t, err)
		assert.Equal(t, http.StatusForbidden, err.StatusCode)
	})

	t.Run("passes gate with correct token", func(t *testing.T) {
		archive := backup(t, h, "")
		r := prepareMultipartRequest(t, "", archive)
		r.Header.Set(setuptoken.HeaderName, "secret-token")
		require.Nil(t, h.restore(httptest.NewRecorder(), r))
	})
}

func Test_restore_keepsInitializationTimeoutAfterFailure(t *testing.T) {
	t.Parallel()

	tests := map[string]func(t *testing.T) *http.Request{
		"invalid payload": func(t *testing.T) *http.Request {
			return httptest.NewRequest(http.MethodPost, "http://localhost/", strings.NewReader("x"))
		},
		"invalid archive": func(t *testing.T) *http.Request {
			return prepareMultipartRequest(t, "", []byte("x"))
		},
	}

	for name, newRequest := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			datastore := testhelpers.NewDatastore(testhelpers.WithUsers([]portainer.User{}))
			adminMonitor := adminmonitor.New(200*time.Millisecond, datastore)
			adminMonitor.Start(t.Context())

			h := NewHandler(testhelpers.NewTestRequestBouncer(), datastore, offlinegate.NewOfflineGate(), t.TempDir(), func() {}, adminMonitor)

			require.NotNil(t, h.restore(httptest.NewRecorder(), newRequest(t)))
			require.Eventually(t, adminMonitor.WasInstanceDisabled, 5*time.Second, 10*time.Millisecond)
		})
	}
}

func Test_restore_archiveWithoutDatabaseIsABadRequest(t *testing.T) {
	t.Parallel()

	for _, err := range []error{operations.ErrDatabaseMissing, operations.ErrDatabaseInvalid, operations.ErrEncryptionKeyMissing} {
		require.Equal(t, http.StatusBadRequest, restoreError(fmt.Errorf("restore: %w", err)).StatusCode)
	}
}

func Test_s3Restore(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	var archive []byte
	bucket := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write(archive)
	}))
	t.Cleanup(bucket.Close)

	newHandler := func(users []portainer.User, setupToken string) (*Handler, *bool) {
		datastore := withDatabase(t, testhelpers.NewDatastore(
			testhelpers.WithUsers(users),
			testhelpers.WithEdgeJobs([]portainer.EdgeJob{}),
		))

		stopped := false
		h := NewHandler(
			testhelpers.NewTestRequestBouncer(),
			datastore,
			offlinegate.NewOfflineGate(),
			prepareFilestorePath(t),
			func() { stopped = true },
			adminmonitor.New(time.Hour, datastore),
		)
		h.SetupToken = setupToken

		return h, &stopped
	}

	call := func(h *Handler, setupToken, password string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"accessKeyID":"key","secretAccessKey":"secret","bucketName":"backups","s3CompatibleHost":%q,"filename":"backup","password":%q}`, bucket.URL, password)
		r := httptest.NewRequest(http.MethodPost, "/backup/s3/restore", strings.NewReader(body))
		r.Header.Set(setuptoken.HeaderName, setupToken)

		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)

		return w
	}

	h, stopped := newHandler([]portainer.User{}, "token")
	archive = backup(t, h, "password")

	assert.Equal(t, http.StatusForbidden, call(h, "wrong", "password").Code)

	open, _ := newHandler([]portainer.User{}, "")
	assert.Equal(t, http.StatusForbidden, call(open, "", "password").Code, "not without a setup token")

	initialized, _ := newHandler([]portainer.User{{ID: 1, Role: portainer.AdministratorRole}}, "token")
	assert.Equal(t, http.StatusBadRequest, call(initialized, "token", "password").Code)

	assert.Zero(t, requests.Load(), "a refused request connects to nothing")

	assert.Equal(t, http.StatusInternalServerError, call(h, "token", "wrong").Code)
	assert.False(t, *stopped)

	w := call(h, "token", "password")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.True(t, *stopped, "restarts with the restored data")

	left, err := filepath.Glob(filesystem.JoinPaths(h.filestorePath, "s3-restore-*"))
	require.NoError(t, err)
	assert.Empty(t, left)
}

func prepareMultipartRequest(t *testing.T, password string, file []byte) *http.Request {
	var body bytes.Buffer

	w := multipart.NewWriter(&body)
	err := w.WriteField("password", password)
	require.NoError(t, err)

	fw, err := w.CreateFormFile("file", "filename")
	require.NoError(t, err)

	_, err = io.Copy(fw, bytes.NewReader(file))
	require.NoError(t, err)

	r := httptest.NewRequest(http.MethodPost, "http://localhost/", &body)
	r.Header.Set("Content-Type", w.FormDataContentType())

	err = w.Close()
	require.NoError(t, err)

	return r
}
