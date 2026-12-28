package datastore

import (
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/filesystem"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The database is exported and imported when an encryption key is added to an instance.
func TestExportImport_keepsTheS3Backup(t *testing.T) {
	t.Parallel()

	settings := &portainer.S3BackupSettings{BucketName: "backups", SecretAccessKey: "secret", Password: "a-long-password", Retention: 3}
	status := &portainer.S3BackupStatus{Failed: true, Error: "refused"}

	_, source := MustNewTestStore(t, true, false)
	require.NoError(t, source.UpdateTx(func(tx dataservices.DataStoreTx) error {
		if err := tx.S3Backup().UpdateSettings(settings); err != nil {
			return err
		}

		return tx.S3Backup().UpdateStatus(status)
	}))

	file := filesystem.JoinPaths(t.TempDir(), "export.json")
	require.NoError(t, source.Export(file))

	_, target := MustNewTestStore(t, true, false)
	require.NoError(t, target.Import(file))

	require.NoError(t, target.ViewTx(func(tx dataservices.DataStoreTx) error {
		importedSettings, err := tx.S3Backup().Settings()
		require.NoError(t, err)
		assert.Equal(t, settings, importedSettings)

		importedStatus, err := tx.S3Backup().Status()
		require.NoError(t, err)
		assert.Equal(t, status, importedStatus)

		return nil
	}))
}
