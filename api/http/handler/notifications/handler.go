package notifications

import (
	"errors"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/ratelimit"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/notifications"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"

	"github.com/gorilla/mux"
)

// secretHeader carries the secret of a webhook when its receiver reads events.
const secretHeader = "X-Webhook-Secret"

// Handler serves the events and the settings of the notifications.
type Handler struct {
	*mux.Router
	service *notifications.Service
	limiter *ratelimit.Limiter
}

// NewHandler creates a handler for the notifications. limiter restricts the calls of those
// who read events with the secret of a webhook.
func NewHandler(bouncer security.BouncerService, service *notifications.Service, limiter *ratelimit.Limiter) *Handler {
	h := &Handler{
		Router:  mux.NewRouter(),
		service: service,
		limiter: limiter,
	}

	admin := func(path, method string, handler httperror.LoggerHandler) {
		h.Handle(path, bouncer.AdminAccess(handler)).Methods(method)
	}

	admin("/notifications/settings", http.MethodGet, h.settings)
	admin("/notifications/settings", http.MethodPut, h.updateSettings)
	admin("/notifications/email/test", http.MethodPost, h.testEmail)
	admin("/notifications/webhooks/test", http.MethodPost, h.testWebhook)
	admin("/notifications/webhooks/{id}/secret", http.MethodGet, h.webhookSecret)
	admin("/notifications/webhooks/{id}/secret", http.MethodPost, h.renewWebhookSecret)
	admin("/notifications/events", http.MethodGet, h.events)
	admin("/notifications/events/{id}", http.MethodGet, h.event)
	admin("/notifications/deliveries", http.MethodGet, h.deliveries)
	admin("/notifications/deliveries/{id}/retry", http.MethodPost, h.retry)

	// Checked by the secret of the webhook
	h.Handle("/notifications/webhooks/{id}/events",
		bouncer.PublicAccess(httperror.LoggerHandler(h.webhookEvents))).Methods(http.MethodGet)
	h.Handle("/notifications/webhooks/{id}/events/{eventId}",
		bouncer.PublicAccess(httperror.LoggerHandler(h.webhookEvent))).Methods(http.MethodGet)

	return h
}

func toHandlerError(message string, err error) *httperror.HandlerError {
	if _, ok := errors.AsType[*notifications.SettingsError](err); ok {
		return httperror.BadRequest(message, err)
	}

	if errors.Is(err, notifications.ErrNotFound) {
		return httperror.NotFound(message, err)
	}

	return httperror.InternalServerError(message, err)
}

func withoutSecrets(settings portainer.NotificationSettings) portainer.NotificationSettings {
	settings.Email.Password = ""

	webhooks := make([]portainer.NotificationWebhook, 0, len(settings.Webhooks))
	for _, webhook := range settings.Webhooks {
		webhook.Secret = ""
		webhooks = append(webhooks, webhook)
	}
	settings.Webhooks = webhooks

	return settings
}
