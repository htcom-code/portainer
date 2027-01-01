package notifications

import (
	"errors"
	"net/http"
	"slices"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/notifications"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/request"
	"github.com/portainer/portainer/pkg/libhttp/response"
)

// @id NotificationEventsList
// @summary List events
// @description List what happened in Portainer, oldest first. To read all events, ask again with after set to the last ID until the list is empty. Events are kept for 90 days.
// @description **Access policy**: administrator
// @tags notifications
// @security ApiKeyAuth
// @security jwt
// @produce json
// @param after query int false "Only events with a larger ID"
// @param limit query int false "Number of events, at most 1000"
// @success 200 {array} notifications.Event "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 500 "Server error"
// @router /notifications/events [get]
func (h *Handler) events(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	return h.listEvents(w, r, nil)
}

// @id NotificationEventInspect
// @summary Get an event
// @description **Access policy**: administrator
// @tags notifications
// @security ApiKeyAuth
// @security jwt
// @produce json
// @param id path int true "Event identifier"
// @success 200 {object} notifications.Event "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 404 "Event not found"
// @failure 500 "Server error"
// @router /notifications/events/{id} [get]
func (h *Handler) event(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	event, httpErr := h.readEvent(r, "id")
	if httpErr != nil {
		return httpErr
	}

	return response.JSON(w, event)
}

// @id NotificationWebhookEventsList
// @summary List the events of a webhook
// @description For the receiver of a webhook, which needs no account of Portainer. Lists the events that the webhook is set to, oldest first. To catch up on missed calls, ask with after set to the last known ID.
// @description **Access policy**: public, with the secret of the webhook in the header X-Webhook-Secret
// @tags notifications
// @produce json
// @param id path string true "Webhook identifier"
// @param X-Webhook-Secret header string true "Secret of the webhook"
// @param after query int false "Only events with a larger ID"
// @param limit query int false "Number of events, at most 1000"
// @success 200 {array} notifications.Event "Success"
// @failure 400 "Invalid request"
// @failure 403 "Wrong secret, or the webhook does not exist or is off"
// @failure 429 "Too many requests"
// @failure 500 "Server error"
// @router /notifications/webhooks/{id}/events [get]
func (h *Handler) webhookEvents(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	webhook, httpErr := h.authorize(w, r)
	if httpErr != nil {
		return httpErr
	}

	if len(webhook.Events) == 0 {
		return response.JSON(w, []notifications.Event{})
	}

	return h.listEvents(w, r, webhook.Events)
}

// @id NotificationWebhookEventInspect
// @summary Get an event of a webhook
// @description For the receiver of a webhook, which needs no account of Portainer. The calls of the webhook contain the address of this request.
// @description **Access policy**: public, with the secret of the webhook in the header X-Webhook-Secret
// @tags notifications
// @produce json
// @param id path string true "Webhook identifier"
// @param eventId path int true "Event identifier"
// @param X-Webhook-Secret header string true "Secret of the webhook"
// @success 200 {object} notifications.Event "Success"
// @failure 400 "Invalid request"
// @failure 403 "Wrong secret, or the webhook does not exist or is off"
// @failure 404 "Event not found, or the webhook is not set to it"
// @failure 429 "Too many requests"
// @failure 500 "Server error"
// @router /notifications/webhooks/{id}/events/{eventId} [get]
func (h *Handler) webhookEvent(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	webhook, httpErr := h.authorize(w, r)
	if httpErr != nil {
		return httpErr
	}

	event, httpErr := h.readEvent(r, "eventId")
	if httpErr != nil {
		return httpErr
	}

	if !slices.Contains(webhook.Events, event.Type) {
		return toHandlerError("Unable to find the event", notifications.ErrNotFound)
	}

	return response.JSON(w, event)
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) (*portainer.NotificationWebhook, *httperror.HandlerError) {
	if httpErr := security.CheckWebhookRate(w, r, h.limiter); httpErr != nil {
		return nil, httpErr
	}

	id, err := request.RetrieveRouteVariableValue(r, "id")
	if err != nil {
		return nil, httperror.BadRequest("Invalid webhook identifier route variable", err)
	}

	webhook, err := h.service.AuthorizeWebhook(id, r.Header.Get(secretHeader))
	if errors.Is(err, notifications.ErrNotFound) {
		return nil, httperror.Forbidden("Access denied to the events", errors.New("the secret is missing or not valid"))
	} else if err != nil {
		return nil, httperror.InternalServerError("Unable to check the secret", err)
	}

	return webhook, nil
}

func (h *Handler) readEvent(r *http.Request, variable string) (*notifications.Event, *httperror.HandlerError) {
	id, err := request.RetrieveNumericRouteVariableValue(r, variable)
	if err != nil {
		return nil, httperror.BadRequest("Invalid event identifier route variable", err)
	}

	event, err := h.service.Event(id)
	if err != nil {
		return nil, toHandlerError("Unable to find the event", err)
	}

	return event, nil
}

func (h *Handler) listEvents(w http.ResponseWriter, r *http.Request, types []portainer.NotificationEventType) *httperror.HandlerError {
	after, err := request.RetrieveNumericQueryParameter(r, "after", true)
	if err != nil {
		return httperror.BadRequest("Invalid query parameter: after", err)
	}

	limit, err := request.RetrieveNumericQueryParameter(r, "limit", true)
	if err != nil {
		return httperror.BadRequest("Invalid query parameter: limit", err)
	}

	events, err := h.service.Events(after, limit, types)
	if err != nil {
		return toHandlerError("Unable to retrieve the events", err)
	}

	return response.JSON(w, events)
}

// @id NotificationDeliveriesList
// @summary List deliveries
// @description List the newest 200 deliveries of events by e-mail and to webhooks, newest first.
// @description **Access policy**: administrator
// @tags notifications
// @security ApiKeyAuth
// @security jwt
// @produce json
// @success 200 {array} notifications.Delivery "Success"
// @failure 403 "Permission denied"
// @failure 500 "Server error"
// @router /notifications/deliveries [get]
func (h *Handler) deliveries(w http.ResponseWriter, _ *http.Request) *httperror.HandlerError {
	deliveries, err := h.service.Deliveries()
	if err != nil {
		return toHandlerError("Unable to retrieve the deliveries", err)
	}

	return response.JSON(w, deliveries)
}

// @id NotificationDeliveryRetry
// @summary Send a failed delivery again
// @description Send a delivery again that failed or was skipped.
// @description **Access policy**: administrator
// @tags notifications
// @security ApiKeyAuth
// @security jwt
// @param id path int true "Delivery identifier"
// @success 204 "Success"
// @failure 400 "Invalid request"
// @failure 403 "Permission denied"
// @failure 404 "Delivery not found"
// @failure 500 "Server error"
// @router /notifications/deliveries/{id}/retry [post]
func (h *Handler) retry(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	id, err := request.RetrieveNumericRouteVariableValue(r, "id")
	if err != nil {
		return httperror.BadRequest("Invalid delivery identifier route variable", err)
	}

	if err := h.service.Retry(id); err != nil {
		return toHandlerError("Unable to send the delivery again", err)
	}

	return response.Empty(w)
}
