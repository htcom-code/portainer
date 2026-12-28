package docker

import (
	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/docker/consts"
	"github.com/portainer/portainer/api/docker/images"

	"github.com/docker/docker/api/types"
	"github.com/rs/zerolog/log"
)

// MoveReferences makes the webhook and the resource control of a container that was
// recreated belong to the new one.
func (c *ContainerService) MoveReferences(oldContainerID string, newContainer *types.ContainerJSON) {
	c.moveWebhook(oldContainerID, newContainer.ID)
	c.copyResourceControl(oldContainerID, newContainer.ID)

	go func() {
		images.EvictImageStatus(oldContainerID)
		images.EvictImageStatus(newContainer.Config.Labels[consts.ComposeStackNameLabel])
		images.EvictImageStatus(newContainer.Config.Labels[consts.SwarmServiceIDLabel])
	}()
}

func (c *ContainerService) copyResourceControl(oldContainerID, newContainerID string) {
	if err := c.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		resourceControl, err := tx.ResourceControl().ResourceControlByResourceIDAndType(oldContainerID, portainer.ContainerResourceControl)
		if err != nil || resourceControl == nil {
			return err
		}

		resourceControl.ResourceID = newContainerID

		return tx.ResourceControl().Create(resourceControl)
	}); err != nil {
		log.Error().Err(err).Str("container_id", newContainerID).Msg("failed to create the resource control of a recreated container")
	}
}

func (c *ContainerService) moveWebhook(oldContainerID, newContainerID string) {
	webhook, err := c.dataStore.Webhook().WebhookByResourceID(oldContainerID)
	if dataservices.IsErrObjectNotFound(err) {
		return
	} else if err != nil {
		log.Error().Err(err).Str("container_id", oldContainerID).Msg("unable to retrieve the webhook of a recreated container")

		return
	}

	webhook.ResourceID = newContainerID
	if err := c.dataStore.Webhook().Update(webhook.ID, webhook); err != nil {
		log.Error().Err(err).Int("webhook_id", int(webhook.ID)).Msg("unable to update the webhook of a recreated container")
	}
}
