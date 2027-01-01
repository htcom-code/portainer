// Package s3 stores backups of Portainer in a bucket of AWS S3 or a compatible service.
package s3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/backup"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/portainer/portainer/api/logs"
	"github.com/portainer/portainer/api/notifications"
	"github.com/portainer/portainer/api/scheduler"

	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/rs/zerolog/log"
)

const (
	// timeout ends a backup that hangs, which would block all later ones.
	timeout = time.Hour

	timeFormat = "20060102T150405Z"
	extension  = ".tar.gz.encrypted"
)

var timePattern = regexp.MustCompile(`^\d{8}T\d{6}Z$`)

// ErrRunning is returned when a backup is started while another one runs.
var ErrRunning = errors.New("a backup to S3 is already running")

// Service creates the backups, on request and on schedule.
type Service struct {
	// The context of the server and not of a request, so that a backup goes on when
	// the browser is closed, and ends when Portainer is stopped.
	ctx           context.Context
	dataStore     dataservices.DataStore
	gate          *offlinegate.OfflineGate
	filestorePath string
	scheduler     *scheduler.Scheduler

	// Notifications is told about backups that fail. nil tells nobody
	Notifications *notifications.Service

	running sync.Mutex

	// mu guards jobID, and keeps the schedule in line with the saved settings
	mu    sync.Mutex
	jobID string
}

// NewService creates a service that works as long as ctx is active.
func NewService(ctx context.Context, dataStore dataservices.DataStore, gate *offlinegate.OfflineGate, filestorePath string, scheduler *scheduler.Scheduler) *Service {
	return &Service{
		ctx:           ctx,
		dataStore:     dataStore,
		gate:          gate,
		filestorePath: filestorePath,
		scheduler:     scheduler,
	}
}

// Start schedules the backups that the saved settings ask for.
func (s *Service) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	settings, err := s.Settings()
	if err != nil {
		return err
	}

	return s.schedule(settings.CronRule)
}

// Settings returns the saved settings with their secrets.
func (s *Service) Settings() (portainer.S3BackupSettings, error) {
	settings := portainer.S3BackupSettings{Retention: DefaultRetention}

	err := s.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		saved, err := tx.S3Backup().Settings()
		if tx.IsErrObjectNotFound(err) {
			return nil
		} else if err != nil {
			return err
		}

		settings = *saved

		return nil
	})

	return settings, err
}

// UpdateSettings saves the settings and applies the schedule. Secrets that updated does
// not have are kept.
func (s *Service) UpdateSettings(updated portainer.S3BackupSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	settings, err := s.complete(updated)
	if err != nil {
		return err
	}

	if err := s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return tx.S3Backup().UpdateSettings(&settings)
	}); err != nil {
		return err
	}

	return s.schedule(settings.CronRule)
}

func (s *Service) complete(updated portainer.S3BackupSettings) (portainer.S3BackupSettings, error) {
	current, err := s.Settings()
	if err != nil {
		return portainer.S3BackupSettings{}, err
	}

	settings := withSecretsOf(current, updated)

	return settings, validate(&settings)
}

// schedule replaces the scheduled job. The caller holds mu.
func (s *Service) schedule(cronRule string) error {
	if s.jobID != "" {
		if err := s.scheduler.StopJob(s.jobID); err != nil {
			return err
		}

		s.jobID = ""
	}

	if cronRule == "" {
		return nil
	}

	jobID, err := s.scheduler.StartJobAt(cronRule, func() error {
		settings, err := s.Settings()
		if err != nil {
			return err
		}

		_, err = s.run(settings)

		return err
	})
	if err != nil {
		return err
	}

	s.jobID = jobID

	return nil
}

// Status returns the result of the last backup. It is empty if there was none.
func (s *Service) Status() (portainer.S3BackupStatus, error) {
	var status portainer.S3BackupStatus

	err := s.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		saved, err := tx.S3Backup().Status()
		if tx.IsErrObjectNotFound(err) {
			return nil
		} else if err != nil {
			return err
		}

		status = *saved

		return nil
	})

	return status, err
}

// Run creates a backup with settings, which may differ from the saved ones. Secrets
// that settings does not have are taken from the saved ones.
func (s *Service) Run(settings portainer.S3BackupSettings) (portainer.S3BackupStatus, error) {
	settings, err := s.complete(settings)
	if err != nil {
		return portainer.S3BackupStatus{}, err
	}

	return s.run(settings)
}

func (s *Service) run(settings portainer.S3BackupSettings) (portainer.S3BackupStatus, error) {
	if !s.running.TryLock() {
		return portainer.S3BackupStatus{}, ErrRunning
	}
	defer s.running.Unlock()

	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()

	started := time.Now().UTC()
	status, err := s.create(ctx, &settings, started)
	status.TimestampUTC = started.Format(time.RFC3339)
	if err != nil {
		status.Failed = true
		status.Error = err.Error()
	} else {
		log.Info().Str("object", status.ObjectName).Int64("size", status.Size).Msg("stored a backup in S3")
	}

	if saveErr := s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return tx.S3Backup().UpdateStatus(&status)
	}); saveErr != nil {
		log.Error().Err(saveErr).Msg("failed to save the result of the backup to S3")
	}

	if err != nil {
		s.Notifications.Publish(notifications.BackupFailed, "The backup to S3 failed", map[string]string{
			"bucket": settings.BucketName,
			"error":  status.Error,
		})
	}

	return status, err
}

func (s *Service) create(ctx context.Context, settings *portainer.S3BackupSettings, started time.Time) (portainer.S3BackupStatus, error) {
	var status portainer.S3BackupStatus

	namePrefix, err := s.namePrefix(settings)
	if err != nil {
		return status, err
	}

	archivePath, err := backup.CreateBackupArchive(settings.Password, s.gate, s.dataStore, s.filestorePath)
	if err != nil {
		return status, fmt.Errorf("failed to create the backup: %w", err)
	}
	defer func() {
		// Holds the files of the backup without encryption, too
		if err := os.RemoveAll(filepath.Dir(archivePath)); err != nil {
			log.Warn().Err(err).Msg("failed to remove the temporary files of a backup")
		}
	}()

	archive, err := os.Open(archivePath)
	if err != nil {
		return status, err
	}
	defer logs.CloseAndLogErr(archive)

	hash := sha256.New()
	size, err := io.Copy(hash, archive)
	if err != nil {
		return status, err
	}

	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return status, err
	}

	client := newClient(settings)
	key := namePrefix + started.Format(timeFormat) + extension
	digest := hex.EncodeToString(hash.Sum(nil))

	if err := upload(ctx, client, settings.BucketName, key, archive, size, digest); err != nil {
		return status, fmt.Errorf("failed to upload the backup: %w", err)
	}

	status.ObjectName = key
	status.Size = size
	status.SHA256 = digest

	// The backup itself is complete, so this is not a failure
	if err := removeOld(ctx, client, settings, namePrefix, key); err != nil {
		log.Warn().Err(err).Msg("failed to remove old backups from S3")
		status.Warning = "Old backups could not be removed: " + err.Error()
	}

	return status, nil
}

// namePrefix returns the beginning of the object names of this instance. Instances that
// share a bucket and a prefix do not remove the backups of each other because of it.
func (s *Service) namePrefix(settings *portainer.S3BackupSettings) (string, error) {
	instanceID, err := s.dataStore.Version().InstanceID()
	if err != nil {
		return "", fmt.Errorf("failed to read the instance ID: %w", err)
	}

	prefix := "portainer-backup_" + instanceID[:min(8, len(instanceID))] + "_"
	if settings.Prefix != "" {
		prefix = settings.Prefix + "/" + prefix
	}

	return prefix, nil
}

// removeOld keeps the newest backups of this instance. It never removes current.
func removeOld(ctx context.Context, client *awss3.Client, settings *portainer.S3BackupSettings, namePrefix, current string) error {
	keys, err := list(ctx, client, settings.BucketName, namePrefix)
	if err != nil {
		return err
	}

	var errs []error
	for _, key := range expired(keys, namePrefix, current, settings.Retention) {
		if err := remove(ctx, client, settings.BucketName, key); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// expired returns the backups among keys that are beyond the newest retention ones.
// Everything that is not named like a backup of this instance is left alone.
func expired(keys []string, namePrefix, current string, retention int) []string {
	backups := []string{}
	for _, key := range keys {
		if len(key) < len(namePrefix)+len(extension) || key[:len(namePrefix)] != namePrefix || key[len(key)-len(extension):] != extension {
			continue
		}

		if key != current && timePattern.MatchString(key[len(namePrefix):len(key)-len(extension)]) {
			backups = append(backups, key)
		}
	}

	// The names differ in the time only, so that they sort by age
	slices.Sort(backups)
	slices.Reverse(backups)

	return backups[min(retention-1, len(backups)):]
}
