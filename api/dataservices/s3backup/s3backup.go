// Package s3backup stores the settings and the last result of the backups to S3.
//
// They are apart from the application settings, which more parts of the application
// read and return, because they hold the secret key and the password of the backups.
package s3backup

import (
	portainer "github.com/portainer/portainer/api"
)

const (
	// BucketName represents the name of the bucket where this service stores data.
	BucketName = "s3_backup"

	settingsKey = "SETTINGS"
	statusKey   = "STATUS"
)

// Service represents a service for managing the backups to S3.
type Service struct {
	connection portainer.Connection
}

// ServiceTx is the Service within a transaction.
type ServiceTx struct {
	tx portainer.Transaction
}

// NewService creates a new instance of a service.
func NewService(connection portainer.Connection) (*Service, error) {
	if err := connection.SetServiceName(BucketName); err != nil {
		return nil, err
	}

	return &Service{connection: connection}, nil
}

func (service *Service) BucketName() string {
	return BucketName
}

func (service *Service) Tx(tx portainer.Transaction) ServiceTx {
	return ServiceTx{tx: tx}
}

func (service ServiceTx) BucketName() string {
	return BucketName
}

// Settings returns the settings, or an object not found error if there are none yet.
func (service ServiceTx) Settings() (*portainer.S3BackupSettings, error) {
	var settings portainer.S3BackupSettings
	if err := service.tx.GetObject(BucketName, []byte(settingsKey), &settings); err != nil {
		return nil, err
	}

	return &settings, nil
}

func (service ServiceTx) UpdateSettings(settings *portainer.S3BackupSettings) error {
	return service.tx.UpdateObject(BucketName, []byte(settingsKey), settings)
}

// Status returns the result of the last backup, or an object not found error if there
// was none yet.
func (service ServiceTx) Status() (*portainer.S3BackupStatus, error) {
	var status portainer.S3BackupStatus
	if err := service.tx.GetObject(BucketName, []byte(statusKey), &status); err != nil {
		return nil, err
	}

	return &status, nil
}

func (service ServiceTx) UpdateStatus(status *portainer.S3BackupStatus) error {
	return service.tx.UpdateObject(BucketName, []byte(statusKey), status)
}
