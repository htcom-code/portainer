package mcpoauth

import (
	"errors"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/mcpoauth"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/request"
	"github.com/portainer/portainer/pkg/libhttp/response"
)

func consentError(err error) *httperror.HandlerError {
	switch {
	case errors.Is(err, mcpoauth.ErrInvalidRequest):
		return httperror.BadRequest(err.Error(), err)
	case errors.Is(err, mcpoauth.ErrDisabled):
		return httperror.NotFound(err.Error(), err)
	case errors.Is(err, mcpoauth.ErrBusy):
		return httperror.NewError(http.StatusServiceUnavailable, err.Error(), err)
	default:
		return httperror.InternalServerError("Unable to process the authorization request", err)
	}
}

type consentInspectResponse struct {
	mcpoauth.ConsentView
	// Username is the user the application would act for.
	Username string `json:"Username" example:"bob"`
}

// @id MCPOAuthConsentInspect
// @summary Inspect an MCP authorization request
// @description Returns what the consent page shows about the authorization request of an MCP client: the client, where it returns to and what it asks for. From this call on the request belongs to the signed-in user.
// @description **Access policy**: authenticated
// @tags mcp_oauth
// @security jwt
// @produce json
// @param request query string true "The sealed authorization request from the address of the consent page"
// @success 200 {object} consentInspectResponse "Success"
// @failure 400 "The request is not valid anymore"
// @failure 404 "OAuth sign-in to the MCP endpoint is not enabled"
// @failure 500 "Server error"
// @router /oauth/consent [get]
func (h *Handler) consentInspect(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	tokenData, err := security.RetrieveTokenData(r)
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve user authentication token", err)
	}

	sealed, err := request.RetrieveQueryParameter(r, "request", false)
	if err != nil {
		return httperror.BadRequest("Invalid query parameter: request", err)
	}

	view, err := h.service.OpenRequest(sealed, tokenData.ID)
	if err != nil {
		return consentError(err)
	}

	w.Header().Set("Cache-Control", "no-store")

	return response.JSON(w, consentInspectResponse{ConsentView: *view, Username: tokenData.Username})
}

type consentDecidePayload struct {
	// Request is the sealed authorization request
	Request string `json:"Request" validate:"required"`
	// Approve is true to connect the application, false to refuse
	Approve bool `json:"Approve" example:"true"`
	// Write allows the application to make changes. It only has an effect when the application asked for it and the MCP settings allow changes
	Write bool `json:"Write" example:"false"`
}

func (payload *consentDecidePayload) Validate(_ *http.Request) error {
	if payload.Request == "" {
		return errors.New("the authorization request is missing")
	}

	return nil
}

type consentDecideResponse struct {
	// RedirectURL is where the browser continues: the application's redirect URI, with the result
	RedirectURL string `json:"RedirectURL"`
}

// @id MCPOAuthConsentDecide
// @summary Approve or refuse an MCP authorization request
// @description Records the decision of the signed-in user about the authorization request of an MCP client and returns the address the browser continues at. A request is decided once.
// @description **Access policy**: authenticated
// @tags mcp_oauth
// @security jwt
// @accept json
// @produce json
// @param body body consentDecidePayload true "Decision"
// @success 200 {object} consentDecideResponse "Success"
// @failure 400 "The request is not valid anymore"
// @failure 404 "OAuth sign-in to the MCP endpoint is not enabled"
// @failure 500 "Server error"
// @router /oauth/consent [post]
func (h *Handler) consentDecide(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	tokenData, err := security.RetrieveTokenData(r)
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve user authentication token", err)
	}

	var payload consentDecidePayload
	if err := request.DecodeAndValidateJSONPayload(r, &payload); err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	redirectURL, err := h.service.Decide(payload.Request, tokenData.ID, payload.Approve, payload.Write)
	if err != nil {
		return consentError(err)
	}

	w.Header().Set("Cache-Control", "no-store")

	return response.JSON(w, consentDecideResponse{RedirectURL: redirectURL})
}

// @id MCPOAuthGrantList
// @summary List connected MCP applications
// @description Lists the applications that were given access to the MCP endpoint with OAuth: those of the signed-in user, or those of every user when all is true (administrators only). No token is ever part of the answer.
// @description **Access policy**: authenticated
// @tags mcp_oauth
// @security jwt
// @produce json
// @param all query boolean false "List the applications of every user (administrators only)"
// @success 200 {array} mcpoauth.GrantView "Success"
// @failure 403 "Only administrators can list the applications of every user"
// @failure 500 "Server error"
// @router /oauth/grants [get]
func (h *Handler) grantList(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	tokenData, err := security.RetrieveTokenData(r)
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve user authentication token", err)
	}

	all, _ := request.RetrieveBooleanQueryParameter(r, "all", true)
	if all && tokenData.Role != portainer.AdministratorRole {
		return httperror.Forbidden("Only administrators can list the applications of every user", errAdminOnly)
	}

	grants, err := h.service.Grants(tokenData.ID, all)
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve the connected applications", err)
	}

	return response.JSON(w, grants)
}

// @id MCPOAuthGrantDelete
// @summary Disconnect an MCP application
// @description Ends the access an application was given to the MCP endpoint with OAuth. Its tokens stop working at once. Users disconnect their own applications; administrators disconnect anyone's.
// @description **Access policy**: authenticated
// @tags mcp_oauth
// @security jwt
// @param id path int true "Identifier of the connected application"
// @success 204 "Success"
// @failure 404 "Connected application not found"
// @failure 500 "Server error"
// @router /oauth/grants/{id} [delete]
func (h *Handler) grantDelete(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	tokenData, err := security.RetrieveTokenData(r)
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve user authentication token", err)
	}

	id, err := request.RetrieveNumericRouteVariableValue(r, "id")
	if err != nil {
		return httperror.BadRequest("Invalid identifier", err)
	}

	err = h.service.RevokeGrant(portainer.MCPOAuthGrantID(id), tokenData.ID, tokenData.Role == portainer.AdministratorRole)
	if errors.Is(err, mcpoauth.ErrGrantNotFound) {
		return httperror.NotFound(err.Error(), err)
	} else if err != nil {
		return httperror.InternalServerError("Unable to disconnect the application", err)
	}

	return response.Empty(w)
}
