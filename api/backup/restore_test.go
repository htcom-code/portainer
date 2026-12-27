package backup

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/archive"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/http/offlinegate"

	"github.com/stretchr/testify/require"
)

func writeFile(t *testing.T, content string, elem ...string) {
	t.Helper()

	path := filesystem.JoinPaths(elem[0], elem[1:]...)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// databaseBytes returns a valid database that has no users.
func databaseBytes(t *testing.T) string {
	t.Helper()

	_, store := datastore.MustNewTestStore(t, true, false)

	var buf bytes.Buffer
	require.NoError(t, store.BackupTo(&buf))

	return buf.String()
}

func archiveOf(t *testing.T, files map[string]string) io.Reader {
	t.Helper()

	dir := t.TempDir()
	for name, content := range files {
		writeFile(t, content, dir, name)
	}

	path, err := archive.TarGzDir(dir)
	require.NoError(t, err)

	data, err := os.ReadFile(path)
	require.NoError(t, err)

	return bytes.NewReader(data)
}

// newInstance returns a store with one user, so a replaced database is noticed.
func newInstance(t *testing.T) (*datastore.Store, string) {
	t.Helper()

	_, store := datastore.MustNewTestStore(t, true, false)
	require.NoError(t, store.User().Create(&portainer.User{Username: "keep-me"}))

	return store, store.GetConnection().GetStorePath()
}

func requireUntouched(t *testing.T, store *datastore.Store, storePath string) {
	t.Helper()

	// Reading and writing also proves that the database is open again.
	users, err := store.User().ReadAll()
	require.NoError(t, err)
	require.Len(t, users, 1)
	require.Equal(t, "keep-me", users[0].Username)
	require.NoError(t, store.User().Create(&portainer.User{Username: "after"}))

	require.FileExists(t, filesystem.JoinPaths(storePath, "portainer.db"))
	requireNoLeftovers(t, storePath)
}

func requireNoLeftovers(t *testing.T, storePath string) {
	t.Helper()

	require.NoDirExists(t, filesystem.JoinPaths(storePath, "restore"))

	previous, err := filepath.Glob(filesystem.JoinPaths(storePath, "restore-previous-*"))
	require.NoError(t, err)
	require.Empty(t, previous)
}

func TestRestoreArchive_RejectsUnusableDatabase(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		files    map[string]string
		expected error
	}{
		{"no database", map[string]string{"portainer.key": "new"}, ErrDatabaseMissing},
		{"similar file name", map[string]string{"portainer.db.bak": "x"}, ErrDatabaseMissing},
		{"empty database", map[string]string{"portainer.db": ""}, ErrDatabaseInvalid},
		{"corrupt database", map[string]string{"portainer.db": "not a database"}, ErrDatabaseInvalid},
		{"encrypted database without a key", map[string]string{"portainer.edb": "x"}, ErrEncryptionKeyMissing},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			store, storePath := newInstance(t)

			err := RestoreArchive(archiveOf(t, test.files), "", storePath, offlinegate.NewOfflineGate(), store, func() {
				t.Error("a rejected restore must not restart the server")
			})
			require.ErrorIs(t, err, test.expected)

			requireUntouched(t, store, storePath)
		})
	}
}

func TestRestoreArchive_RollsBackWhenCopyFails(t *testing.T) {
	t.Parallel()

	store, storePath := newInstance(t)
	writeFile(t, "old", storePath, "certs", "cert.pem")
	// A file where the archive has a directory makes the copy of "tls" fail, after
	// the entries before it were already replaced.
	require.NoError(t, os.RemoveAll(filesystem.JoinPaths(storePath, "tls")))
	writeFile(t, "old", storePath, "tls")

	files := map[string]string{
		"portainer.db":   databaseBytes(t),
		"certs/cert.pem": "new",
		"config.json":    "new",
		"tls/ca.pem":     "new",
	}

	err := RestoreArchive(archiveOf(t, files), "", storePath, offlinegate.NewOfflineGate(), store, func() {
		t.Error("a failed restore must not restart the server")
	})
	require.Error(t, err)

	requireUntouched(t, store, storePath)

	for _, path := range []string{"certs/cert.pem", "tls"} {
		content, err := os.ReadFile(filesystem.JoinPaths(storePath, path))
		require.NoError(t, err)
		require.Equal(t, "old", string(content))
	}

	require.NoFileExists(t, filesystem.JoinPaths(storePath, "config.json"))
}

func TestRestoreArchive_ReplacesFilesAndDatabase(t *testing.T) {
	t.Parallel()

	store, storePath := newInstance(t)
	writeFile(t, "old", storePath, "certs", "cert.pem")

	database := databaseBytes(t)
	// Older backups hold everything in a subdirectory.
	files := map[string]string{
		"backup/portainer.db":   database,
		"backup/certs/cert.pem": "new",
	}

	restarted := false
	err := RestoreArchive(archiveOf(t, files), "", storePath, offlinegate.NewOfflineGate(), store, func() { restarted = true })
	require.NoError(t, err)
	require.True(t, restarted)

	content, err := os.ReadFile(filesystem.JoinPaths(storePath, "certs", "cert.pem"))
	require.NoError(t, err)
	require.Equal(t, "new", string(content))

	content, err = os.ReadFile(filesystem.JoinPaths(storePath, "portainer.db"))
	require.NoError(t, err)
	require.Equal(t, database, string(content))

	requireNoLeftovers(t, storePath)
}

type failingDataStore struct {
	dataservices.DataStore
}

func (failingDataStore) BackupTo(io.Writer) error {
	return errors.New("disk full")
}

func TestCreateBackupArchive_RemovesFilesOnFailure(t *testing.T) {
	t.Parallel()

	store, storePath := newInstance(t)

	_, err := CreateBackupArchive("", offlinegate.NewOfflineGate(), failingDataStore{store}, storePath)
	require.Error(t, err)

	entries, err := os.ReadDir(filesystem.JoinPaths(storePath, "backup"))
	require.NoError(t, err)
	require.Empty(t, entries)
}
