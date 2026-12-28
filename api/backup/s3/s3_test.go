package s3

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/crypto"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/portainer/portainer/api/scheduler"
	"github.com/portainer/portainer/pkg/fips"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() {
	fips.InitFIPS(false)
}

const testPassword = "a-long-password"

// bucket is a small S3 service with one bucket named "backups".
type bucket struct {
	mu         sync.Mutex
	objects    map[string][]byte
	refuse     bool
	keepOnList bool
	entered    chan struct{}
	release    chan struct{}
}

func (b *bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if b.entered != nil && r.Method == http.MethodPut {
		b.entered <- struct{}{}
		<-b.release
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	key, ok := strings.CutPrefix(r.URL.Path, "/backups")
	key = strings.TrimPrefix(key, "/")

	switch {
	case !ok || b.refuse || !strings.Contains(r.Header.Get("Authorization"), "Credential=key/"):
		w.WriteHeader(http.StatusForbidden)
	case r.Method == http.MethodPut:
		content, _ := io.ReadAll(r.Body)
		b.objects[key] = content
	case r.Method == http.MethodDelete && b.keepOnList:
		w.WriteHeader(http.StatusForbidden)
	case r.Method == http.MethodDelete:
		delete(b.objects, key)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet:
		type object struct{ Key string }
		result := struct {
			XMLName  xml.Name `xml:"ListBucketResult"`
			Contents []object
		}{}
		for key := range b.objects {
			if strings.HasPrefix(key, r.URL.Query().Get("prefix")) {
				result.Contents = append(result.Contents, object{Key: key})
			}
		}

		content, _ := xml.Marshal(result)
		_, _ = w.Write(content)
	}
}

func (b *bucket) keys() []string {
	b.mu.Lock()
	defer b.mu.Unlock()

	keys := make([]string, 0, len(b.objects))
	for key := range b.objects {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	return keys
}

func setup(t *testing.T) (*Service, *bucket, portainer.S3BackupSettings) {
	t.Helper()

	_, store := datastore.MustNewTestStore(t, true, false)
	require.NoError(t, store.Version().UpdateInstanceID("299ab403-70a8-4c05-92f7-bf7a994d50df"))

	b := &bucket{objects: map[string][]byte{}}
	server := httptest.NewServer(b)
	t.Cleanup(server.Close)

	sched := scheduler.NewScheduler(t.Context())
	t.Cleanup(func() { _ = sched.Shutdown() })

	filestore := t.TempDir()
	require.NoError(t, os.WriteFile(filesystem.JoinPaths(filestore, "portainer.key"), []byte("private"), 0600))

	return NewService(t.Context(), store, offlinegate.NewOfflineGate(), filestore, sched), b, portainer.S3BackupSettings{
		AccessKeyID:      "key",
		SecretAccessKey:  "secret",
		BucketName:       "backups",
		Prefix:           "portainer",
		S3CompatibleHost: server.URL,
		Password:         testPassword,
		Retention:        2,
	}
}

func TestRun_storesAnEncryptedBackup(t *testing.T) {
	t.Parallel()
	service, b, settings := setup(t)

	status, err := service.Run(settings)
	require.NoError(t, err)

	require.Equal(t, []string{status.ObjectName}, b.keys())
	assert.Regexp(t, `^portainer/portainer-backup_299ab403_\d{8}T\d{6}Z\.tar\.gz\.encrypted$`, status.ObjectName)

	content := b.objects[status.ObjectName]
	digest := sha256.Sum256(content)
	assert.Equal(t, hex.EncodeToString(digest[:]), status.SHA256)
	assert.Equal(t, int64(len(content)), status.Size)

	decrypted, err := crypto.AesDecrypt(bytes.NewReader(content), []byte(testPassword))
	require.NoError(t, err)
	archive, err := io.ReadAll(decrypted)
	require.NoError(t, err)
	assert.Equal(t, []byte{0x1f, 0x8b}, archive[:2], "a gzip file once decrypted")

	saved, err := service.Status()
	require.NoError(t, err)
	assert.Equal(t, status, saved)
	assert.False(t, saved.Failed)

	left, err := filepath.Glob(filesystem.JoinPaths(service.filestorePath, "backup", "*"))
	require.NoError(t, err)
	assert.Empty(t, left, "no copy without encryption stays on the disk")
}

func TestRun_reportsFailures(t *testing.T) {
	t.Parallel()
	service, b, settings := setup(t)
	b.refuse = true

	_, err := service.Run(settings)
	require.Error(t, err)

	status, err := service.Status()
	require.NoError(t, err)
	assert.True(t, status.Failed)
	assert.NotEmpty(t, status.TimestampUTC)
	assert.NotContains(t, status.Error, "secret")
	assert.NotContains(t, status.Error, testPassword)
}

func TestRun_keepsTheNewestBackups(t *testing.T) {
	t.Parallel()
	service, b, settings := setup(t)

	const own = "portainer/portainer-backup_299ab403_"
	b.objects = map[string][]byte{
		own + "20240101T000000Z" + extension:                               {},
		own + "20240102T000000Z" + extension:                               {},
		own + "20240103T000000Z" + extension:                               {},
		own + "notes.txt":                                                  {},
		"portainer/portainer-backup_ffffffff_20200101T000000Z" + extension: {},
	}

	status, err := service.Run(settings)
	require.NoError(t, err)
	assert.Empty(t, status.Warning)

	assert.ElementsMatch(t, []string{
		own + "20240103T000000Z" + extension,
		status.ObjectName,
		own + "notes.txt",
		"portainer/portainer-backup_ffffffff_20200101T000000Z" + extension,
	}, b.keys())
}

func TestRun_warnsWhenOldBackupsStay(t *testing.T) {
	t.Parallel()
	service, b, settings := setup(t)
	settings.Retention = 1
	b.keepOnList = true
	b.objects["portainer/portainer-backup_299ab403_20240101T000000Z"+extension] = nil

	status, err := service.Run(settings)
	require.NoError(t, err)
	assert.False(t, status.Failed)
	assert.NotEmpty(t, status.Warning)
}

func TestRun_onlyOneAtATime(t *testing.T) {
	t.Parallel()
	service, b, settings := setup(t)
	b.entered, b.release = make(chan struct{}), make(chan struct{})

	done := make(chan error)
	go func() {
		_, err := service.Run(settings)
		done <- err
	}()

	<-b.entered
	_, err := service.Run(settings)
	require.ErrorIs(t, err, ErrRunning)

	close(b.release)
	require.NoError(t, <-done)

	status, err := service.Status()
	require.NoError(t, err)
	assert.False(t, status.Failed, "a refused backup does not replace the result")
}

func TestUpdateSettings_keepsSecrets(t *testing.T) {
	t.Parallel()
	service, _, settings := setup(t)
	require.NoError(t, service.UpdateSettings(settings))

	settings.SecretAccessKey, settings.Password, settings.Retention = "", "", 0
	settings.CronRule = " 0 2 * * * "
	require.NoError(t, service.UpdateSettings(settings))

	saved, err := service.Settings()
	require.NoError(t, err)
	assert.Equal(t, "secret", saved.SecretAccessKey)
	assert.Equal(t, testPassword, saved.Password)
	assert.Equal(t, DefaultRetention, saved.Retention)
	assert.Equal(t, "0 2 * * *", saved.CronRule)
	assert.NotEmpty(t, service.jobID)

	settings.CronRule = ""
	require.NoError(t, service.UpdateSettings(settings))
	assert.Empty(t, service.jobID)
}

func TestUpdateSettings_refusesInvalidOnes(t *testing.T) {
	t.Parallel()
	service, _, valid := setup(t)

	for name, change := range map[string]func(*portainer.S3BackupSettings){
		"no password":      func(s *portainer.S3BackupSettings) { s.Password = "" },
		"short password":   func(s *portainer.S3BackupSettings) { s.Password = "short" },
		"no bucket":        func(s *portainer.S3BackupSettings) { s.BucketName = "" },
		"bucket with path": func(s *portainer.S3BackupSettings) { s.BucketName = "a/b" },
		"no secret":        func(s *portainer.S3BackupSettings) { s.SecretAccessKey = "" },
		"every second":     func(s *portainer.S3BackupSettings) { s.CronRule = "@every 1s" },
		"six fields":       func(s *portainer.S3BackupSettings) { s.CronRule = "* * * * * *" },
		"never":            func(s *portainer.S3BackupSettings) { s.CronRule = "0 0 31 2 *" },
		"negative":         func(s *portainer.S3BackupSettings) { s.Retention = -1 },
		"host scheme":      func(s *portainer.S3BackupSettings) { s.S3CompatibleHost = "s3.example.com" },
		"host credentials": func(s *portainer.S3BackupSettings) { s.S3CompatibleHost = "https://a:b@s3.example.com" },
		"host path":        func(s *portainer.S3BackupSettings) { s.S3CompatibleHost = "https://s3.example.com/x" },
		"prefix":           func(s *portainer.S3BackupSettings) { s.Prefix = "a//b" },
	} {
		t.Run(name, func(t *testing.T) {
			settings := valid
			change(&settings)

			var settingsErr *SettingsError
			require.ErrorAs(t, service.UpdateSettings(settings), &settingsErr)
		})
	}

	saved, err := service.Settings()
	require.NoError(t, err)
	assert.Empty(t, saved.BucketName)
}
