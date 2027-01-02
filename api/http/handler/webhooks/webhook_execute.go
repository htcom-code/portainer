package webhooks

import (
	"context"
	"errors"
	"net/http"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/docker/imagepolicy"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/registryutils"
	"github.com/portainer/portainer/api/logs"
	"github.com/portainer/portainer/api/notifications"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/request"
	"github.com/portainer/portainer/pkg/libhttp/response"
	"github.com/rs/zerolog/log"

	dockertypes "github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/image"
)

// @id WebhookExecute
// @summary Execute a webhook
// @description Pulls the image of the docker service or container of the webhook, and updates the service or recreates the container
// @description **Access policy**: public
// @tags webhooks
// @param id path string true "Webhook token"
// @param tag query string false "Tag of the image to use instead of the current one"
// @success 202 "Webhook executed"
// @failure 400
// @failure 403 "The settings accept calls from private networks only"
// @failure 409 "The container is already being recreated"
// @failure 429 "Too many calls from this address"
// @failure 500
// @router /webhooks/{id} [post]
func (handler *Handler) webhookExecute(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	if httpErr := security.CheckWebhookRate(w, r, handler.WebhookLimiter); httpErr != nil {
		return httpErr
	}

	if httpErr := security.CheckWebhookOrigin(r, handler.DataStore, handler.TrustedProxies); httpErr != nil {
		return httpErr
	}

	webhookToken, err := request.RetrieveRouteVariableValue(r, "token")
	if err != nil {
		return httperror.InternalServerError("Invalid service id parameter", err)
	}

	webhook, err := handler.DataStore.Webhook().WebhookByToken(webhookToken)
	if handler.DataStore.IsErrObjectNotFound(err) {
		return httperror.NotFound("Unable to find a webhook with this token", err)
	} else if err != nil {
		return httperror.InternalServerError("Unable to retrieve webhook from the database", err)
	}

	resourceID := webhook.ResourceID
	endpointID := webhook.EndpointID
	registryID := webhook.RegistryID
	webhookType := webhook.WebhookType

	endpoint, err := handler.DataStore.Endpoint().Endpoint(endpointID)
	if handler.DataStore.IsErrObjectNotFound(err) {
		return httperror.NotFound("Unable to find an environment with the specified identifier inside the database", err)
	} else if err != nil {
		return httperror.InternalServerError("Unable to find an environment with the specified identifier inside the database", err)
	}

	imageTag, _ := request.RetrieveQueryParameter(r, "tag", true)

	switch webhookType {
	case portainer.ServiceWebhook:
		return handler.executeServiceWebhook(w, r, endpoint, resourceID, registryID, imageTag)
	case portainer.ContainerWebhook:
		return handler.executeContainerWebhook(w, r, endpoint, webhook, imageTag)
	default:
		return httperror.InternalServerError("Unsupported webhook type", errors.New("Webhooks for this resource are not currently supported"))
	}
}

func (handler *Handler) executeServiceWebhook(
	w http.ResponseWriter,
	r *http.Request,
	endpoint *portainer.Endpoint,
	resourceID string,
	registryID portainer.RegistryID,
	imageTag string,
) *httperror.HandlerError {
	dockerClient, err := handler.DockerClientFactory.CreateClient(endpoint, "", nil)
	if err != nil {
		return httperror.InternalServerError("Error creating docker client", err)
	}
	defer logs.CloseAndLogErr(dockerClient)

	service, _, err := dockerClient.ServiceInspectWithRaw(context.Background(), resourceID, dockertypes.ServiceInspectOptions{InsertDefaults: true})
	if err != nil {
		return httperror.InternalServerError("Error looking up service", err)
	}

	publish := func(err error) {
		notifications.FromContext(r.Context()).PublishRedeploy("service", service.Spec.Name, endpoint.Name, "", err != nil)
	}

	service.Spec.TaskTemplate.ForceUpdate++

	imageName := strings.Split(service.Spec.TaskTemplate.ContainerSpec.Image, "@sha")[0]
	service.Spec.TaskTemplate.ContainerSpec.Image = imageName

	if imageTag != "" {
		tagIndex := strings.LastIndex(imageName, ":")
		if tagIndex == -1 {
			tagIndex = len(imageName)
		}

		service.Spec.TaskTemplate.ContainerSpec.Image = imageName[:tagIndex] + ":" + imageTag
	}

	// By name only: the nodes of the swarm have their own images
	if err := imagepolicy.Enforce(r.Context(), endpoint, imagepolicy.OfService(&service.Spec), nil); err != nil {
		publish(err)

		return httperror.Forbidden("Unable to update the service", errImagePolicy)
	}

	serviceUpdateOptions := dockertypes.ServiceUpdateOptions{
		QueryRegistry: true,
	}

	if registryID != 0 {
		registry, err := handler.DataStore.Registry().Read(registryID)
		if err != nil {
			return httperror.InternalServerError("Error getting registry", err)
		}

		if registry.Authentication {
			if err := registryutils.EnsureRegTokenValid(handler.DataStore, registry); err != nil {
				log.Warn().Err(err).Msgf("registry auth token renewal failed for registry %d", registry.ID)
			}

			serviceUpdateOptions.EncodedRegistryAuth, err = registryutils.GetRegistryAuthHeader(registry)
			if err != nil {
				return httperror.InternalServerError("Error getting registry auth header", err)
			}
		}
	}

	if imageTag != "" {
		rc, err := dockerClient.ImagePull(context.Background(), service.Spec.TaskTemplate.ContainerSpec.Image, image.PullOptions{RegistryAuth: serviceUpdateOptions.EncodedRegistryAuth})
		if err != nil {
			publish(err)

			return httperror.NotFound("Error pulling image with the specified tag", err)
		}
		defer logs.CloseAndLogErr(rc)
	}

	_, err = dockerClient.ServiceUpdate(context.Background(), resourceID, service.Version, service.Spec, serviceUpdateOptions)
	publish(err)

	if err != nil {
		return httperror.InternalServerError("Error updating service", err)
	}

	return response.Empty(w)
}
