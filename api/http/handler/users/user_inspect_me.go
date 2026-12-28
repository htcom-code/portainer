package users

import (
	"net/http"
	"slices"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/security"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/response"
)

type CurrentUserInspectResponse struct {
	*portainer.User
	ForceChangePassword bool `json:"forceChangePassword"`
	// Environments for which the user has the read-only role
	ReadOnlyEndpoints []portainer.EndpointID `json:"readOnlyEndpoints" example:"1"`
}

// @id CurrentUserInspect
// @summary Inspect the current user user
// @description Retrieve details about the current  user.
// @description User passwords are filtered out, and should never be accessible.
// @description **Access policy**: authenticated
// @tags users
// @security ApiKeyAuth
// @security jwt
// @produce json
// @success 200 {object} CurrentUserInspectResponse "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 404 "User not found"
// @failure 500 "Server error"
// @router /users/me [get]
func (handler *Handler) userInspectMe(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	tokenData, err := security.RetrieveTokenData(r)
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve user authentication token", err)
	}

	securityContext, err := security.RetrieveRestrictedRequestContext(r)
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve info from request context", err)
	}

	user, err := handler.DataStore.User().Read(securityContext.UserID)
	if handler.DataStore.IsErrObjectNotFound(err) {
		return httperror.NotFound("Unable to find a user with the specified identifier inside the database", err)
	} else if err != nil {
		return httperror.InternalServerError("Unable to find a user with the specified identifier inside the database", err)
	}

	readOnlyIDs, err := handler.readOnlyEndpoints(securityContext)
	if err != nil {
		return httperror.InternalServerError("Unable to resolve the roles of the user", err)
	}

	hideFields(user)
	return response.JSON(
		w,
		&CurrentUserInspectResponse{
			User:                user,
			ForceChangePassword: tokenData.ForceChangePassword,
			ReadOnlyEndpoints:   readOnlyIDs,
		},
	)
}

func (handler *Handler) readOnlyEndpoints(securityContext *security.RestrictedRequestContext) ([]portainer.EndpointID, error) {
	ids := []portainer.EndpointID{}
	if securityContext.IsAdmin {
		return ids, nil
	}

	err := handler.DataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		endpoints, err := tx.Endpoint().Endpoints()
		if err != nil {
			return err
		}

		groups, err := tx.EndpointGroup().ReadAll()
		if err != nil {
			return err
		}

		ids = security.ReadOnlyEndpointIDs(endpoints, groups, securityContext.UserID, securityContext.UserMemberships).Keys()
		slices.Sort(ids)

		return nil
	})

	return ids, err
}
