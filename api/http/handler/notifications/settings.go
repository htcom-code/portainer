package notifications

import (
	"errors"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/notifications"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/request"
	"github.com/portainer/portainer/pkg/libhttp/response"
)

type settingsResponse struct {
	portainer.NotificationSettings
	// Whether a password of the mail server is saved
	HasEmailPassword bool `json:"hasEmailPassword" example:"true"`
}

type settingsPayload struct {
	portainer.NotificationSettings
}

// Validate leaves the checks to the service, which knows the saved secrets.
func (p *settingsPayload) Validate(_ *http.Request) error {
	return nil
}

type emailPayload struct {
	portainer.NotificationEmail
}

// Validate leaves the checks to the service, which knows the saved password.
func (p *emailPayload) Validate(_ *http.Request) error {
	return nil
}

type webhookPayload struct {
	portainer.NotificationWebhook
}

// Validate leaves the checks to the service.
func (p *webhookPayload) Validate(_ *http.Request) error {
	return nil
}

type secretResponse struct {
	// Secret that signs the calls of the webhook, and with which its receiver reads events
	Secret string `json:"secret" example:"Q3M5Z..."`
}

// @id NotificationSettingsInspect
// @summary Get the notification settings
// @description Get where events are sent to. The password of the mail server and the secrets of the webhooks are left out.
// @description **Access policy**: administrator
// @tags notifications
// @security ApiKeyAuth
// @security jwt
// @produce json
// @success 200 {object} settingsResponse "Success"
// @failure 403 "Permission denied"
// @failure 500 "Server error"
// @router /notifications/settings [get]
func (h *Handler) settings(w http.ResponseWriter, _ *http.Request) *httperror.HandlerError {
	settings, err := h.service.Settings()
	if err != nil {
		return toHandlerError("Unable to retrieve the notification settings", err)
	}

	return response.JSON(w, settingsResponse{
		NotificationSettings: withoutSecrets(settings),
		HasEmailPassword:     settings.Email.Password != "",
	})
}

// @id NotificationSettingsUpdate
// @summary Update the notification settings
// @description Replace where events are sent to. An empty password keeps the saved one. A webhook without ID is a new one and gets its ID and secret from the server. With e-mail on, a mail server that changed is connected to first, and the settings are only saved if it accepts that.
// @description **Access policy**: administrator
// @tags notifications
// @security ApiKeyAuth
// @security jwt
// @accept json
// @param body body portainer.NotificationSettings true "Settings"
// @success 204 "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 500 "Server error"
// @router /notifications/settings [put]
func (h *Handler) updateSettings(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	payload, err := request.GetPayload[settingsPayload](r)
	if err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	if err := h.service.UpdateSettings(r.Context(), payload.NotificationSettings); err != nil {
		return toHandlerError("Unable to save the notification settings", err)
	}

	return response.Empty(w)
}

// @id NotificationEmailTest
// @summary Send a test e-mail
// @description Send a message to the recipients with the given settings, which are not saved. An empty password stands for the saved one. The status is 200 even if the message could not be sent; the response tells at which step it failed.
// @description **Access policy**: administrator
// @tags notifications
// @security ApiKeyAuth
// @security jwt
// @accept json
// @produce json
// @param body body portainer.NotificationEmail true "E-mail settings"
// @success 200 {object} notifications.TestResult "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 500 "Server error"
// @router /notifications/email/test [post]
func (h *Handler) testEmail(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	payload, err := request.GetPayload[emailPayload](r)
	if err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	return testResponse(w, func() (notifications.TestResult, error) {
		return h.service.TestEmail(r.Context(), payload.NotificationEmail)
	})
}

// @id NotificationWebhookTest
// @summary Send a test call to a webhook
// @description Call a webhook with the given settings, which are not saved. The status is 200 even if the call failed; the response tells why.
// @description **Access policy**: administrator
// @tags notifications
// @security ApiKeyAuth
// @security jwt
// @accept json
// @produce json
// @param body body portainer.NotificationWebhook true "Webhook"
// @success 200 {object} notifications.TestResult "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 500 "Server error"
// @router /notifications/webhooks/test [post]
func (h *Handler) testWebhook(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	payload, err := request.GetPayload[webhookPayload](r)
	if err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	return testResponse(w, func() (notifications.TestResult, error) {
		return h.service.TestWebhook(r.Context(), payload.NotificationWebhook)
	})
}

func testResponse(w http.ResponseWriter, test func() (notifications.TestResult, error)) *httperror.HandlerError {
	result, err := test()
	if err != nil {
		return toHandlerError("Unable to send the test", err)
	}

	return response.JSON(w, result)
}

// @id NotificationWebhookSecret
// @summary Get the secret of a notification webhook
// @description Get the secret with which the calls are signed in the header X-Hub-Signature-256, and with which the receiver reads events. Not available through the MCP endpoint.
// @description **Access policy**: administrator
// @tags notifications
// @security ApiKeyAuth
// @security jwt
// @produce json
// @param id path string true "Webhook identifier"
// @success 200 {object} secretResponse "Success"
// @failure 403 "Permission denied"
// @failure 404 "Webhook not found"
// @failure 500 "Server error"
// @router /notifications/webhooks/{id}/secret [get]
func (h *Handler) webhookSecret(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	return secretOf(w, r, func(id string) (string, error) {
		webhook, err := h.service.Webhook(id)
		if err != nil {
			return "", err
		}

		return webhook.Secret, nil
	})
}

// @id NotificationWebhookSecretRenew
// @summary Replace the secret of a notification webhook
// @description The old secret stops working at once. Not available through the MCP endpoint.
// @description **Access policy**: administrator
// @tags notifications
// @security ApiKeyAuth
// @security jwt
// @produce json
// @param id path string true "Webhook identifier"
// @success 200 {object} secretResponse "Success"
// @failure 403 "Permission denied"
// @failure 404 "Webhook not found"
// @failure 500 "Server error"
// @router /notifications/webhooks/{id}/secret [post]
func (h *Handler) renewWebhookSecret(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	return secretOf(w, r, h.service.RenewWebhookSecret)
}

func secretOf(w http.ResponseWriter, r *http.Request, get func(id string) (string, error)) *httperror.HandlerError {
	if inprocess.IsInProcess(r) {
		return httperror.Forbidden("The webhook secret is not available to MCP clients", errors.New("in-process request for a webhook secret"))
	}

	id, err := request.RetrieveRouteVariableValue(r, "id")
	if err != nil {
		return httperror.BadRequest("Invalid webhook identifier route variable", err)
	}

	secret, err := get(id)
	if err != nil {
		return toHandlerError("Unable to retrieve the secret of the webhook", err)
	}

	return response.JSON(w, secretResponse{Secret: secret})
}
