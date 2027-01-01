// Package notification stores where events are sent to.
//
// The settings are apart from the application settings, which more parts of the
// application read and return, because they hold passwords and keys.
package notification

import (
	portainer "github.com/portainer/portainer/api"
)

const (
	// BucketName represents the name of the bucket where this service stores data.
	BucketName = "notification"

	settingsKey = "SETTINGS"
)

// Service represents a service for managing the notification settings.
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
func (service ServiceTx) Settings() (*portainer.NotificationSettings, error) {
	var settings portainer.NotificationSettings
	if err := service.tx.GetObject(BucketName, []byte(settingsKey), &settings); err != nil {
		return nil, err
	}

	return &settings, nil
}

func (service ServiceTx) UpdateSettings(settings *portainer.NotificationSettings) error {
	return service.tx.UpdateObject(BucketName, []byte(settingsKey), settings)
}
