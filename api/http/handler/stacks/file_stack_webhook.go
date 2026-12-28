package stacks

import (
	"errors"
	"fmt"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/git/update"
	"github.com/portainer/portainer/api/stacks/stackutils"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"

	"github.com/google/uuid"
)

// validateWebhookID accepts an empty ID, which stands for no webhook.
func validateWebhookID(webhookID string) error {
	if webhookID == "" {
		return nil
	}

	if _, err := uuid.Parse(webhookID); err != nil {
		return errors.New("Invalid Webhook format")
	}

	return nil
}

// ensureUniqueWebhookID refuses a webhook ID that another stack uses already.
func (handler *Handler) ensureUniqueWebhookID(tx dataservices.DataStoreTx, webhookID string) *httperror.HandlerError {
	if webhookID == "" {
		return nil
	}

	isUnique, err := handler.checkUniqueWebhookID(tx, webhookID)
	if err != nil {
		return httperror.InternalServerError("Unable to check for webhook ID collision", err)
	}

	if !isUnique {
		return httperror.Conflict(fmt.Sprintf("Webhook ID: %s already exists", webhookID), stackutils.ErrWebhookIDAlreadyExists)
	}

	return nil
}

// fileStackWebhookPayload holds the webhook settings in the update of a stack that is
// not deployed from Git.
type fileStackWebhookPayload struct {
	// A UUID to identify the webhook of the stack. A call pulls the images and redeploys the stack. An update without this field keeps the webhook, an empty value removes it
	Webhook *string `example:"05de31a2-79fa-4644-9c12-faa67e5c49f0"`
	// Refuse webhook calls without a valid signature. An update without this field keeps the current value
	WebhookSignature *bool `example:"false"`
	// Environment variables that a webhook call may set to an image tag, as in ?IMAGE_TAG=1.2.3. An update without this field keeps the current value
	WebhookVariables []string `example:"IMAGE_TAG"`
}

func (payload *fileStackWebhookPayload) validateWebhook() error {
	if payload.Webhook != nil {
		if err := validateWebhookID(*payload.Webhook); err != nil {
			return err
		}
	}

	return update.ValidateWebhookVariables(payload.WebhookVariables)
}

// updateFileStackWebhook applies the webhook settings of an update to stack. The
// settings of a stack that was deployed from Git until now are not carried over.
func (handler *Handler) updateFileStackWebhook(tx dataservices.DataStoreTx, stack *portainer.Stack, payload fileStackWebhookPayload) *httperror.HandlerError {
	current := stack.AutoUpdate
	if stack.WorkflowID != 0 || current == nil {
		current = &portainer.AutoUpdateSettings{}
	}

	webhookID := current.Webhook
	if payload.Webhook != nil {
		webhookID = *payload.Webhook
	}

	if webhookID == "" {
		stack.AutoUpdate = nil

		return nil
	}

	if stack.AutoUpdate == nil || stack.AutoUpdate.Webhook != webhookID {
		if httpErr := handler.ensureUniqueWebhookID(tx, webhookID); httpErr != nil {
			return httpErr
		}
	}

	updated := &portainer.AutoUpdateSettings{
		Webhook:          webhookID,
		WebhookSignature: payload.WebhookSignature,
		WebhookVariables: payload.WebhookVariables,
	}
	keepWebhookOptions(current, updated)
	stack.AutoUpdate = updated

	return nil
}
