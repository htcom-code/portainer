package edgestacks

import (
	"context"
	"slices"
	"strconv"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/docker/imagepolicy"
	"github.com/portainer/portainer/api/internal/edge"
	"github.com/portainer/portainer/api/internal/edge/edgestacks"

	"github.com/rs/zerolog/log"
)

// restrictedEndpoints returns the environments of the edge groups that have an image policy.
func restrictedEndpoints(tx dataservices.DataStoreTx, edgeGroups []portainer.EdgeGroupID) ([]portainer.Endpoint, error) {
	relationConfig, err := edge.FetchEndpointRelationsConfig(tx)
	if err != nil {
		return nil, err
	}

	ids, err := edge.EdgeStackRelatedEndpoints(edgeGroups, relationConfig.Endpoints, relationConfig.EndpointGroups, relationConfig.EdgeGroups)
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(slices.Clone(relationConfig.Endpoints), func(endpoint portainer.Endpoint) bool {
		return !imagepolicy.IsOn(endpoint.SecuritySettings.ImagePolicy) || !slices.Contains(ids, endpoint.ID)
	}), nil
}

// enforceImagePolicyOnCreate checks a new edge stack, whose files are stored already. They are
// removed if it is refused.
func (handler *Handler) enforceImagePolicyOnCreate(ctx context.Context, tx dataservices.DataStoreTx, stack *portainer.EdgeStack) error {
	endpoints, err := restrictedEndpoints(tx, stack.EdgeGroups)
	if err != nil || len(endpoints) == 0 {
		return err
	}

	if err := edgestacks.EnforceImagePolicy(ctx, stack, endpoints); err != nil {
		if err := handler.FileService.RemoveDirectory(handler.FileService.GetEdgeStackProjectPath(strconv.Itoa(int(stack.ID)))); err != nil {
			log.Warn().Err(err).Msg("unable to remove the files of a refused edge stack")
		}

		return err
	}

	return nil
}
