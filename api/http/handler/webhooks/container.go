package webhooks

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/docker"
	"github.com/portainer/portainer/api/docker/consts"
	"github.com/portainer/portainer/api/docker/imagepolicy"
	"github.com/portainer/portainer/api/logs"
	"github.com/portainer/portainer/api/notifications"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/response"

	"github.com/containerd/errdefs"
	"github.com/docker/docker/api/types/container"
	"github.com/rs/zerolog/log"
)

// containerWebhookTimeout ends a call whose image can't be pulled
const containerWebhookTimeout = 15 * time.Minute

// errImagePolicy does not name the allowed sources: the caller may be anybody with the URL
var errImagePolicy = errors.New("the image policy of the environment does not allow the image")

// executeContainerWebhook pulls the image of a container and recreates it.
func (handler *Handler) executeContainerWebhook(w http.ResponseWriter, r *http.Request, endpoint *portainer.Endpoint, webhook *portainer.Webhook, imageTag string) *httperror.HandlerError {
	// Goes on when the caller, often a CI job with a short timeout, does not wait
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), containerWebhookTimeout)
	defer cancel()

	// Checked for every call: the environment may have changed since the creation
	inspect, httpErr := handler.webhookContainer(ctx, endpoint, webhook.ResourceID)
	if httpErr != nil {
		return httpErr
	}

	newContainer, err := handler.ContainerService.Recreate(ctx, endpoint, webhook.ResourceID, true, imageTag, "")
	if errors.Is(err, docker.ErrRecreateInProgress) {
		return httperror.Conflict("Unable to recreate the container", err)
	}

	notifications.FromContext(ctx).PublishRedeploy("container", strings.TrimPrefix(inspect.Name, "/"), endpoint.Name, "", err != nil)

	if err != nil {
		// The error may name internal hosts, and the caller may be anybody with the URL
		log.Error().Err(err).Int("webhook_id", int(webhook.ID)).Str("container_id", webhook.ResourceID).Msg("a webhook failed to recreate a container")

		if imagepolicy.HTTPError(err) != nil {
			return httperror.Forbidden("Unable to recreate the container", errImagePolicy)
		}

		return httperror.InternalServerError("Unable to recreate the container", errors.New("the log of Portainer has the reason"))
	}

	handler.ContainerService.MoveReferences(webhook.ResourceID, newContainer)

	return response.Empty(w)
}

// checkContainer returns the full ID of a container that a webhook is made for.
func (handler *Handler) checkContainer(r *http.Request, endpointID portainer.EndpointID, containerID string) (string, *httperror.HandlerError) {
	var endpoint *portainer.Endpoint
	err := handler.DataStore.ViewTx(func(tx dataservices.DataStoreTx) (err error) {
		endpoint, err = tx.Endpoint().Endpoint(endpointID)

		return err
	})
	if handler.DataStore.IsErrObjectNotFound(err) {
		return "", httperror.NotFound("Unable to find an environment with the specified identifier inside the database", err)
	} else if err != nil {
		return "", httperror.InternalServerError("Unable to find an environment with the specified identifier inside the database", err)
	}

	inspect, httpErr := handler.webhookContainer(r.Context(), endpoint, containerID)
	if httpErr != nil {
		return "", httpErr
	}

	return inspect.ID, nil
}

// webhookContainer returns a container, if a webhook can recreate it.
func (handler *Handler) webhookContainer(ctx context.Context, endpoint *portainer.Endpoint, containerID string) (*container.InspectResponse, *httperror.HandlerError) {
	if endpoint.ContainerEngine == portainer.ContainerEnginePodman {
		return nil, httperror.BadRequest("Unable to use a webhook for this container", errors.New("containers of Podman can't be recreated"))
	}

	dockerClient, err := handler.DockerClientFactory.CreateClient(endpoint, "", nil)
	if err != nil {
		return nil, httperror.InternalServerError("Error creating docker client", err)
	}
	defer logs.CloseAndLogErr(dockerClient)

	inspect, err := dockerClient.ContainerInspect(ctx, containerID)
	if errdefs.IsNotFound(err) {
		return nil, httperror.NotFound("Unable to find the container", errors.New("the container does not exist anymore"))
	} else if err != nil {
		return nil, httperror.InternalServerError("Unable to inspect the container", err)
	}

	hostname, _ := os.Hostname()
	if err := checkRecreatable(&inspect, hostname); err != nil {
		return nil, httperror.BadRequest("Unable to use a webhook for this container", err)
	}

	return &inspect, nil
}

func checkRecreatable(inspect *container.InspectResponse, hostname string) error {
	if inspect.Config != nil && inspect.Config.Labels[consts.SwarmServiceIDLabel] != "" {
		return errors.New("the container belongs to a service, use the webhook of the service")
	}

	if inspect.HostConfig != nil && inspect.HostConfig.AutoRemove {
		return errors.New("the container is removed when it stops")
	}

	// Docker names the host of a container after the beginning of its ID
	if len(hostname) == 12 && strings.HasPrefix(inspect.ID, hostname) {
		return errors.New("Portainer can't recreate its own container")
	}

	return nil
}
