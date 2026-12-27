package backup

import (
	"context"
	stderrors "errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/pkg/errors"
	"github.com/portainer/portainer/api/archive"
	"github.com/portainer/portainer/api/crypto"
	"github.com/portainer/portainer/api/database/boltdb"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/portainer/portainer/pkg/fips"

	"github.com/rs/zerolog/log"
)

var (
	// ErrDatabaseMissing is returned when the archive holds no Portainer database.
	ErrDatabaseMissing = errors.New("Portainer database missing from backup file")
	// ErrDatabaseInvalid is returned when the database in the archive cannot be opened.
	ErrDatabaseInvalid = errors.New("Portainer database in the backup file is not valid")
	// ErrEncryptionKeyMissing is returned when the archive holds an encrypted
	// database and this server has no key, so it could not start afterwards.
	ErrEncryptionKeyMissing = errors.New("the backup contains an encrypted database, but this server has no encryption key")
)

var databaseFiles = []string{boltdb.DatabaseFileName, boltdb.EncryptedDatabaseFileName}

// Restores system state from backup archive, will trigger system shutdown, when finished.
// The archive is checked before the running instance is touched. If the restore fails
// after that, the previous files are put back and the database is reopened.
func RestoreArchive(archive io.Reader, password string, filestorePath string, gate *offlinegate.OfflineGate, datastore dataservices.DataStore, shutdownTrigger context.CancelFunc) error {
	// Fips mode only accepts a backup that was encrypted by a fips server, so a
	// missing password is rejected before anything is extracted or shut down.
	if err := RequireEncryptionInFIPSMode(password, fips.FIPSMode()); err != nil {
		return err
	}

	var err error
	if password != "" {
		archive, err = decrypt(archive, password)
		if err != nil {
			return errors.Wrap(err, "failed to decrypt the archive. Please ensure the password is correct and try again")
		}
	}

	extractRoot := filesystem.JoinPaths(filestorePath, "restore")
	extractPath := filesystem.JoinPaths(extractRoot, time.Now().Format("20060102150405"))
	defer func() {
		if err := os.RemoveAll(extractRoot); err != nil {
			log.Warn().Err(err).Msg("failed to clean up restore files")
		}
	}()

	if err := extractArchive(archive, extractPath); err != nil {
		return errors.Wrap(err, "cannot extract files from the archive. Please ensure the password is correct and try again")
	}

	// At some point, backups were created containing a subdirectory, now we need to handle both
	restorePath, err := getRestoreSourcePath(extractPath)
	if err != nil {
		return errors.Wrap(err, "failed to restore from backup")
	}

	if err := checkDatabase(restorePath, datastore.Connection().GetDatabaseFileName()); err != nil {
		return errors.Wrap(err, "failed to restore from backup")
	}

	unlock := gate.Lock()
	defer unlock()

	if err := datastore.Close(); err != nil {
		return errors.Wrap(err, "Failed to stop db")
	}

	if err := replaceFiles(restorePath, filestorePath); err != nil {
		if openErr := datastore.Connection().Open(); openErr != nil {
			log.Error().Err(openErr).Msg("failed to reopen the database after a failed restore")
		}

		return errors.Wrap(err, "failed to restore the system state")
	}

	shutdownTrigger()
	return nil
}

func decrypt(r io.Reader, password string) (io.Reader, error) {
	return crypto.AesDecrypt(r, []byte(password))
}

func extractArchive(r io.Reader, destinationDirPath string) error {
	return archive.ExtractTarGz(r, destinationDirPath)
}

// getRestoreSourcePath returns the directory that holds the database file.
func getRestoreSourcePath(dir string) (string, error) {
	backupDirPath := ""
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if !d.IsDir() && slices.Contains(databaseFiles, d.Name()) {
			backupDirPath = filepath.Dir(path)
			return filepath.SkipAll
		}

		return nil
	})
	if err != nil {
		return "", err
	}

	if backupDirPath == "" {
		return "", ErrDatabaseMissing
	}

	return backupDirPath, nil
}

// checkDatabase verifies that this server can start with the database in srcDir.
// currentFileName is the database file name that the running server uses.
func checkDatabase(srcDir string, currentFileName string) error {
	for _, filename := range databaseFiles {
		path := filesystem.JoinPaths(srcDir, filename)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}

		if filename == boltdb.EncryptedDatabaseFileName && currentFileName != boltdb.EncryptedDatabaseFileName {
			return ErrEncryptionKeyMissing
		}

		if err := boltdb.CheckFile(path); err != nil {
			log.Error().Err(err).Str("filename", filename).Msg("the database in the backup file cannot be opened")
			return ErrDatabaseInvalid
		}
	}

	return nil
}

// replaceFiles restores srcDir over destinationDir. On failure it puts the previous
// files back. The copy of the previous files is only kept when that fails too.
func replaceFiles(srcDir string, destinationDir string) error {
	// Not inside the restore directory: that one is always removed, and this may
	// become the only copy of the previous database.
	previousDir, err := os.MkdirTemp(destinationDir, "restore-previous-")
	if err != nil {
		return err
	}

	keepPrevious := false
	defer func() {
		if keepPrevious {
			return
		}

		if err := os.RemoveAll(previousDir); err != nil {
			log.Warn().Err(err).Str("path", previousDir).Msg("failed to remove the previous files after a restore")
		}
	}()

	existed := make(map[string]bool, len(filesToBackup))
	for _, filename := range filesToBackup {
		path := filesystem.JoinPaths(destinationDir, filename)
		if _, err := os.Lstat(path); err == nil {
			existed[filename] = true
		} else if !os.IsNotExist(err) {
			return err
		}

		if err := filesystem.CopyPath(path, previousDir); err != nil {
			return err
		}
	}

	// Nothing has changed up to here. The database is moved instead of copied, so that
	// putting it back needs no disk space. Moving both files also prevents ending up
	// with an encrypted and an unencrypted database.
	err = moveDatabase(destinationDir, previousDir)
	if err == nil {
		err = copyFiles(srcDir, destinationDir)
		if err == nil {
			return nil
		}

		err = stderrors.Join(err, removeRestored(destinationDir, existed))
	}

	rollbackErr := stderrors.Join(copyFilesOf(filesToBackup, previousDir, destinationDir), moveDatabase(previousDir, destinationDir))
	if rollbackErr != nil {
		keepPrevious = true
		log.Error().Err(rollbackErr).Str("path", previousDir).Msg("failed to put the previous files back, they are kept in this directory")
	}

	return err
}

func copyFiles(srcDir string, destinationDir string) error {
	return copyFilesOf(slices.Concat(filesToBackup, databaseFiles), srcDir, destinationDir)
}

// copyFilesOf copies the given entries and skips the ones that srcDir does not have.
func copyFilesOf(filenames []string, srcDir string, destinationDir string) error {
	for _, filename := range filenames {
		if err := filesystem.CopyPath(filesystem.JoinPaths(srcDir, filename), destinationDir); err != nil {
			return err
		}
	}

	return nil
}

// moveDatabase moves the database files and skips the ones that srcDir does not have.
func moveDatabase(srcDir string, destinationDir string) error {
	for _, filename := range databaseFiles {
		err := os.Rename(filesystem.JoinPaths(srcDir, filename), filesystem.JoinPaths(destinationDir, filename))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
	}

	return nil
}

// removeRestored removes the entries that only exist because of a failed restore.
func removeRestored(dir string, existed map[string]bool) error {
	var errs []error

	for _, filename := range slices.Concat(filesToBackup, databaseFiles) {
		if !existed[filename] {
			errs = append(errs, os.RemoveAll(filesystem.JoinPaths(dir, filename)))
		}
	}

	return stderrors.Join(errs...)
}
