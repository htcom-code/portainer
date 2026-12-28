package stacks

import (
	"context"
	"errors"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/stacks/deployments"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/request"
	"github.com/portainer/portainer/pkg/libhttp/response"

	"github.com/google/uuid"
)

// @id WebhookInvoke
// @summary Webhook for triggering stack updates from git
// @description **Access policy**: public
// @description A variable that the webhook of the stack may set is given in the query, as in ?IMAGE_TAG=1.2.3
// @tags stacks
// @param webhookID path string true "Stack identifier"
// @success 200 "Success"
// @failure 400 "Invalid request, or a variable that the webhook may not set"
// @failure 403 "The signature is missing or not valid, or the settings accept calls from private networks only"
// @failure 409 "Autoupdate for the stack isn't available" or "Stack deployment is already in progress"
// @failure 429 "Too many calls from this address"
// @failure 500 "Server error"
// @router /stacks/webhooks/{webhookID} [post]
func (handler *Handler) webhookInvoke(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	if httpErr := security.CheckWebhookRate(w, r, handler.WebhookLimiter); httpErr != nil {
		return httpErr
	}

	if httpErr := security.CheckWebhookOrigin(r, handler.DataStore, handler.TrustedProxies); httpErr != nil {
		return httpErr
	}

	webhookID, err := retrieveUUIDRouteVariableValue(r, "webhookID")
	if err != nil {
		return httperror.BadRequest("Invalid webhook identifier route variable", err)
	}

	stack, err := handler.DataStore.Stack().StackByWebhookID(webhookID.String())
	if err != nil {
		statusCode := http.StatusInternalServerError
		if handler.DataStore.IsErrObjectNotFound(err) {
			statusCode = http.StatusNotFound
		}

		return httperror.NewError(statusCode, "Unable to find the stack by webhook ID", err)
	}

	if httpErr := handler.checkWebhookSignature(w, r, stack); httpErr != nil {
		return httpErr
	}

	variables, httpErr := webhookVariables(r, stack)
	if httpErr != nil {
		return httpErr
	}

	if stack.Status == portainer.StackStatusDeploying {
		return httperror.Conflict("Unable to update stack", errors.New("Stack deployment is already in progress"))
	}

	if err = deployments.RedeployWhenChangedFromWebhook(context.WithoutCancel(r.Context()), stack.ID, handler.StackDeployer, handler.DataStore, handler.GitService, handler.FileService, variables); err != nil {
		var StackAuthorMissingErr *deployments.StackAuthorMissingErr
		if errors.As(err, &StackAuthorMissingErr) {
			return httperror.Conflict("Autoupdate for the stack isn't available", err)
		}

		if errors.Is(err, deployments.ErrDeploymentInProgress) {
			return httperror.Conflict("Unable to update stack", err)
		}

		return httperror.InternalServerError("Failed to update the stack", err)
	}

	return response.Empty(w)
}

func retrieveUUIDRouteVariableValue(r *http.Request, name string) (uuid.UUID, error) {
	webhookID, err := request.RetrieveRouteVariableValue(r, name)
	if err != nil {
		return uuid.Nil, err
	}

	uid, err := uuid.Parse(webhookID)
	if err != nil {
		return uuid.Nil, err
	}

	return uid, nil
}
