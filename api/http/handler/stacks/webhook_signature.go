package stacks

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/inprocess"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/response"
)

// maxWebhookBodySize is the largest payload that GitHub sends.
const maxWebhookBodySize = 25 << 20

var errInvalidWebhookSignature = errors.New("the signature of the webhook call is missing or not valid")

type stackWebhookSecretResponse struct {
	// Secret to enter where the webhook is called from
	Secret string `json:"secret" example:"0f3c..."`
}

// @id StackWebhookSecret
// @summary Get the secret of a stack webhook
// @description Get the secret with which calls to the webhook of the stack are signed. It changes with the webhook identifier. Not available through the MCP endpoint.
// @description **Access policy**: restricted
// @tags stacks
// @security ApiKeyAuth
// @security jwt
// @produce json
// @param id path int true "Stack identifier"
// @success 200 {object} stackWebhookSecretResponse "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 404 "Stack not found, or it has no webhook"
// @failure 500 "Server error"
// @router /stacks/{id}/webhook_secret [get]
func (handler *Handler) stackWebhookSecret(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	if inprocess.IsInProcess(r) {
		return httperror.Forbidden("The webhook secret is not available to MCP clients", errors.New("in-process request for a webhook secret"))
	}

	stack, _, httpErr := handler.readManageableStack(r)
	if httpErr != nil {
		return httpErr
	}

	if stack.AutoUpdate == nil || stack.AutoUpdate.Webhook == "" {
		return httperror.NotFound("The stack has no webhook", errors.New("the stack has no webhook"))
	}

	secret, err := handler.webhookSecret(stack.AutoUpdate.Webhook)
	if err != nil {
		return httperror.InternalServerError("Unable to create the webhook secret", err)
	}

	w.Header().Set("Cache-Control", "no-store")

	return response.JSON(w, stackWebhookSecretResponse{Secret: secret})
}

// webhookSecret derives the secret from the key of the instance. It is not stored, so
// that no response with a stack can contain it.
func (handler *Handler) webhookSecret(webhookID string) (string, error) {
	if handler.SignatureService == nil {
		return "", errors.New("no key to derive the webhook secret from")
	}

	return handler.SignatureService.DeriveSecret("stack-webhook:" + strings.ToLower(webhookID))
}

// checkWebhookSignature refuses a call without a valid signature, if the webhook of
// stack asks for one. It understands GitHub and Gitea, which sign the body, and GitLab,
// which sends the secret itself.
func (handler *Handler) checkWebhookSignature(w http.ResponseWriter, r *http.Request, stack *portainer.Stack) *httperror.HandlerError {
	if !requiresWebhookSignature(stack.AutoUpdate) {
		return nil
	}

	secret, err := handler.webhookSecret(stack.AutoUpdate.Webhook)
	if err != nil {
		return httperror.InternalServerError("Unable to verify the webhook signature", err)
	}

	if token := r.Header.Get("X-Gitlab-Token"); token != "" {
		if subtle.ConstantTimeCompare([]byte(token), []byte(secret)) == 1 {
			return nil
		}

		return httperror.Forbidden("Webhook call refused", errInvalidWebhookSignature)
	}

	encoded, ok := strings.CutPrefix(r.Header.Get("X-Hub-Signature-256"), "sha256=")
	signature, err := hex.DecodeString(encoded)
	if !ok || err != nil || len(signature) != sha256.Size {
		return httperror.Forbidden("Webhook call refused", errInvalidWebhookSignature)
	}

	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := io.Copy(mac, http.MaxBytesReader(w, r.Body, maxWebhookBodySize)); err != nil {
		return httperror.BadRequest("Unable to read the webhook call", err)
	}

	if !hmac.Equal(signature, mac.Sum(nil)) {
		return httperror.Forbidden("Webhook call refused", errInvalidWebhookSignature)
	}

	return nil
}

func requiresWebhookSignature(autoUpdate *portainer.AutoUpdateSettings) bool {
	return autoUpdate != nil && autoUpdate.WebhookSignature != nil && *autoUpdate.WebhookSignature
}

// keepWebhookOptions makes an update keep the options of the webhook that it does not
// mention. A client that does not know them would turn the signature off otherwise.
func keepWebhookOptions(current, updated *portainer.AutoUpdateSettings) {
	if current == nil || updated == nil {
		return
	}

	if updated.WebhookSignature == nil {
		updated.WebhookSignature = current.WebhookSignature
	}

	if updated.WebhookVariables == nil {
		updated.WebhookVariables = current.WebhookVariables
	}
}
