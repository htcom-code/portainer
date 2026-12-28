package resourcecontrols

import (
	"strconv"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	httperrors "github.com/portainer/portainer/api/http/errors"
	"github.com/portainer/portainer/api/http/security"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
)

// checkReadOnlyRole refuses to change who may access a resource to a user who has the
// read-only role for the environment of the resource.
//
// Only the resource control of a stack says which environment it belongs to. For the other
// resources of an environment, the role for any environment is enough to refuse.
func checkReadOnlyRole(tx dataservices.DataStoreTx, resourceControl *portainer.ResourceControl, securityContext *security.RestrictedRequestContext) error {
	if securityContext.IsAdmin || resourceControl.Type == portainer.CustomTemplateResourceControl {
		return nil
	}

	endpoints, err := tx.Endpoint().Endpoints()
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve environments from the database", err)
	}

	groups, err := tx.EndpointGroup().ReadAll()
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve environment groups from the database", err)
	}

	readOnlyIDs := security.ReadOnlyEndpointIDs(endpoints, groups, securityContext.UserID, securityContext.UserMemberships)

	refused := len(readOnlyIDs) > 0
	if endpointID, ok := stackEndpointID(resourceControl); ok {
		refused = readOnlyIDs.Contains(endpointID)
	}

	if refused {
		return httperror.Forbidden("The read-only role does not allow to change the access to resources", httperrors.ErrResourceAccessDenied)
	}

	return nil
}

// stackEndpointID reads the environment from the resource ID that stackutils.ResourceControlID
// creates.
func stackEndpointID(resourceControl *portainer.ResourceControl) (portainer.EndpointID, bool) {
	if resourceControl.Type != portainer.StackResourceControl {
		return 0, false
	}

	prefix, _, found := strings.Cut(resourceControl.ResourceID, "_")
	if !found {
		return 0, false
	}

	id, err := strconv.Atoi(prefix)

	return portainer.EndpointID(id), err == nil
}
