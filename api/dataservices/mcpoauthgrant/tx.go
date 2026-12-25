package mcpoauthgrant

import (
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
)

type ServiceTx struct {
	dataservices.BaseDataServiceTx[portainer.MCPOAuthGrant, portainer.MCPOAuthGrantID]
}

// Create stores a new grant and sets its identifier.
func (service ServiceTx) Create(grant *portainer.MCPOAuthGrant) error {
	return service.Tx.CreateObject(BucketName, func(id uint64) (int, any) {
		grant.ID = portainer.MCPOAuthGrantID(id)

		return int(grant.ID), grant
	})
}

// GrantsByUserID returns the grants of a user.
func (service ServiceTx) GrantsByUserID(userID portainer.UserID) ([]portainer.MCPOAuthGrant, error) {
	return service.ReadAll(func(grant portainer.MCPOAuthGrant) bool {
		return grant.UserID == userID
	})
}

// DeleteByUserID removes the grants of a user.
func (service ServiceTx) DeleteByUserID(userID portainer.UserID) error {
	grants, err := service.GrantsByUserID(userID)
	if err != nil {
		return err
	}

	for _, grant := range grants {
		if err := service.Delete(grant.ID); err != nil {
			return err
		}
	}

	return nil
}

// DeleteAll removes every grant.
func (service ServiceTx) DeleteAll() error {
	grants, err := service.ReadAll()
	if err != nil {
		return err
	}

	for _, grant := range grants {
		if err := service.Delete(grant.ID); err != nil {
			return err
		}
	}

	return nil
}
