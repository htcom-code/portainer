package s3

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	portainer "github.com/portainer/portainer/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDownload(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/backups/folder/backup" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		_, _ = w.Write([]byte("0123456789"))
	}))
	t.Cleanup(server.Close)

	settings := portainer.S3BackupSettings{AccessKeyID: "key", SecretAccessKey: "secret", BucketName: "backups", S3CompatibleHost: server.URL + "/"}
	noHost := settings
	noHost.S3CompatibleHost = "file:///etc"

	dir := t.TempDir()
	files := func() int {
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)

		return len(entries)
	}

	file, remove, err := download(t.Context(), settings, "folder/backup", dir, 10)
	require.NoError(t, err)
	content, err := io.ReadAll(file)
	require.NoError(t, err)
	assert.Equal(t, "0123456789", string(content))
	remove()
	assert.Zero(t, files())

	_, _, err = download(t.Context(), settings, "other", dir, 10)
	require.ErrorContains(t, err, "failed to download")

	for name, call := range map[string]func() error{
		"too large":    func() error { _, _, err := download(t.Context(), settings, "folder/backup", dir, 9); return err },
		"no name":      func() error { _, _, err := Download(t.Context(), settings, " ", dir); return err },
		"invalid host": func() error { _, _, err := Download(t.Context(), noHost, "folder/backup", dir); return err },
	} {
		var settingsErr *SettingsError
		require.ErrorAs(t, call(), &settingsErr, name)
	}

	assert.Zero(t, files(), "nothing stays on the disk after a failure")
}
