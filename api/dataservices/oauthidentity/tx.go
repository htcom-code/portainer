package oauthidentity

import (
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	dserrors "github.com/portainer/portainer/api/dataservices/errors"
)

type ServiceTx struct {
	dataservices.BaseDataServiceTx[portainer.OAuthIdentity, portainer.OAuthIdentityID]
}

// Create links an OAuth identity to a user.
func (service ServiceTx) Create(identity *portainer.OAuthIdentity) error {
	return service.Tx.CreateObject(BucketName, func(id uint64) (int, any) {
		identity.ID = portainer.OAuthIdentityID(id)
		if identity.CreatedAt == 0 {
			identity.CreatedAt = time.Now().Unix()
		}

		return int(identity.ID), identity
	})
}

// IdentityByProviderSubject returns the link of an account at a provider, or an object-not-found error.
// The subject is compared byte for byte: it is an opaque identifier, not a name.
func (service ServiceTx) IdentityByProviderSubject(providerID, subject string) (*portainer.OAuthIdentity, error) {
	identities, err := service.ReadAll(func(identity portainer.OAuthIdentity) bool {
		return identity.ProviderID == providerID && identity.Subject == subject
	})
	if err != nil {
		return nil, err
	}

	if len(identities) == 0 {
		return nil, dserrors.ErrObjectNotFound
	}

	return &identities[0], nil
}

// IdentitiesByUserID returns the links of a user.
func (service ServiceTx) IdentitiesByUserID(userID portainer.UserID) ([]portainer.OAuthIdentity, error) {
	return service.ReadAll(func(identity portainer.OAuthIdentity) bool {
		return identity.UserID == userID
	})
}

// DeleteByUserID removes the links of a user.
func (service ServiceTx) DeleteByUserID(userID portainer.UserID) error {
	return service.deleteWhere(func(identity portainer.OAuthIdentity) bool {
		return identity.UserID == userID
	})
}

// DeleteByProviderID removes the links to a provider.
func (service ServiceTx) DeleteByProviderID(providerID string) error {
	return service.deleteWhere(func(identity portainer.OAuthIdentity) bool {
		return identity.ProviderID == providerID
	})
}

func (service ServiceTx) deleteWhere(predicate func(portainer.OAuthIdentity) bool) error {
	identities, err := service.ReadAll(predicate)
	if err != nil {
		return err
	}

	for _, identity := range identities {
		if err := service.Delete(identity.ID); err != nil {
			return err
		}
	}

	return nil
}
