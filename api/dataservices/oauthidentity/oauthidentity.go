package oauthidentity

import (
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
)

// BucketName represents the name of the bucket where this service stores data.
const BucketName = "oauth_identities"

// Service represents a service for managing the links between OAuth identities and users.
type Service struct {
	dataservices.BaseDataService[portainer.OAuthIdentity, portainer.OAuthIdentityID]
}

// NewService creates a new instance of a service.
func NewService(connection portainer.Connection) (*Service, error) {
	if err := connection.SetServiceName(BucketName); err != nil {
		return nil, err
	}

	return &Service{
		BaseDataService: dataservices.BaseDataService[portainer.OAuthIdentity, portainer.OAuthIdentityID]{
			Bucket:     BucketName,
			Connection: connection,
		},
	}, nil
}

func (service *Service) Tx(tx portainer.Transaction) ServiceTx {
	return ServiceTx{
		BaseDataServiceTx: dataservices.BaseDataServiceTx[portainer.OAuthIdentity, portainer.OAuthIdentityID]{
			Bucket:     BucketName,
			Connection: service.Connection,
			Tx:         tx,
		},
	}
}

// Create links an OAuth identity to a user.
func (service *Service) Create(identity *portainer.OAuthIdentity) error {
	return service.Connection.UpdateTx(func(tx portainer.Transaction) error {
		return service.Tx(tx).Create(identity)
	})
}

// IdentityByProviderSubject returns the link of an account at a provider, or an object-not-found error.
func (service *Service) IdentityByProviderSubject(providerID, subject string) (*portainer.OAuthIdentity, error) {
	var identity *portainer.OAuthIdentity

	return identity, service.Connection.ViewTx(func(tx portainer.Transaction) error {
		var err error
		identity, err = service.Tx(tx).IdentityByProviderSubject(providerID, subject)

		return err
	})
}

// IdentitiesByUserID returns the links of a user.
func (service *Service) IdentitiesByUserID(userID portainer.UserID) ([]portainer.OAuthIdentity, error) {
	var identities []portainer.OAuthIdentity

	return identities, service.Connection.ViewTx(func(tx portainer.Transaction) error {
		var err error
		identities, err = service.Tx(tx).IdentitiesByUserID(userID)

		return err
	})
}

// DeleteByUserID removes the links of a user.
func (service *Service) DeleteByUserID(userID portainer.UserID) error {
	return service.Connection.UpdateTx(func(tx portainer.Transaction) error {
		return service.Tx(tx).DeleteByUserID(userID)
	})
}

// DeleteByProviderID removes the links to a provider.
func (service *Service) DeleteByProviderID(providerID string) error {
	return service.Connection.UpdateTx(func(tx portainer.Transaction) error {
		return service.Tx(tx).DeleteByProviderID(providerID)
	})
}
