package stacks

import (
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/docker/imagepolicy"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
)

// precheckImages refuses a request that deploys an image that the environment blocks.
func (handler *Handler) precheckImages(r *http.Request, stack *portainer.Stack, endpoint *portainer.Endpoint) *httperror.HandlerError {
	err := handler.StackDeployer.PrecheckImages(r.Context(), stack, endpoint)
	if err == nil {
		return nil
	}

	if httpErr := imagepolicy.HTTPError(err); httpErr != nil {
		return httpErr
	}

	return httperror.InternalServerError("Unable to check the images of the stack", err)
}
