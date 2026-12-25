// Package mcpoauthgrant stores the grants users give to MCP clients.
package mcpoauthgrant

import (
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
)

// BucketName represents the name of the bucket where this service stores data.
const BucketName = "mcp_oauth_grants"

// Service represents a service for managing MCP OAuth grants.
type Service struct {
	dataservices.BaseDataService[portainer.MCPOAuthGrant, portainer.MCPOAuthGrantID]
}

// NewService creates a new instance of a service.
func NewService(connection portainer.Connection) (*Service, error) {
	if err := connection.SetServiceName(BucketName); err != nil {
		return nil, err
	}

	return &Service{
		BaseDataService: dataservices.BaseDataService[portainer.MCPOAuthGrant, portainer.MCPOAuthGrantID]{
			Bucket:     BucketName,
			Connection: connection,
		},
	}, nil
}

func (service *Service) Tx(tx portainer.Transaction) ServiceTx {
	return ServiceTx{
		BaseDataServiceTx: dataservices.BaseDataServiceTx[portainer.MCPOAuthGrant, portainer.MCPOAuthGrantID]{
			Bucket:     BucketName,
			Connection: service.Connection,
			Tx:         tx,
		},
	}
}

// Create stores a new grant and sets its identifier.
func (service *Service) Create(grant *portainer.MCPOAuthGrant) error {
	return service.Connection.UpdateTx(func(tx portainer.Transaction) error {
		return service.Tx(tx).Create(grant)
	})
}

// GrantsByUserID returns the grants of a user.
func (service *Service) GrantsByUserID(userID portainer.UserID) ([]portainer.MCPOAuthGrant, error) {
	var grants []portainer.MCPOAuthGrant

	return grants, service.Connection.ViewTx(func(tx portainer.Transaction) error {
		var err error
		grants, err = service.Tx(tx).GrantsByUserID(userID)

		return err
	})
}

// DeleteByUserID removes the grants of a user.
func (service *Service) DeleteByUserID(userID portainer.UserID) error {
	return service.Connection.UpdateTx(func(tx portainer.Transaction) error {
		return service.Tx(tx).DeleteByUserID(userID)
	})
}

// DeleteAll removes every grant.
func (service *Service) DeleteAll() error {
	return service.Connection.UpdateTx(func(tx portainer.Transaction) error {
		return service.Tx(tx).DeleteAll()
	})
}
