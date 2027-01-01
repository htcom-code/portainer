package notifications

import (
	"context"
	"slices"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"

	"github.com/rs/zerolog/log"
)

const (
	// deliveryInterval is how often the service looks for deliveries whose time has come.
	deliveryInterval = 15 * time.Second

	deliveryTimeout = 30 * time.Second
	parallel        = 4

	emailTarget = "email"

	maxDeliveries = 200
)

// retryAfter are the times between the attempts. After the last one a delivery is only
// tried again by hand.
var retryAfter = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 12 * time.Hour}

// DeliveryState is how far a delivery got.
type DeliveryState string

const (
	// DeliveryPending waits for the next attempt.
	DeliveryPending DeliveryState = "pending"
	// DeliverySent was accepted by the mail server or the webhook.
	DeliverySent DeliveryState = "sent"
	// DeliveryFailed is not tried again, except by hand.
	DeliveryFailed DeliveryState = "failed"
	// DeliverySkipped was not sent, because its target was removed or turned off.
	DeliverySkipped DeliveryState = "skipped"
)

// Delivery is an event on its way to one target.
type Delivery struct {
	ID        int                             `json:"id" example:"31"`
	EventID   int                             `json:"eventId" example:"12"`
	EventType portainer.NotificationEventType `json:"eventType" example:"redeploy.failed"`
	// Target is email, or the ID of a webhook
	Target     string        `json:"target" example:"email"`
	TargetName string        `json:"targetName" example:"E-mail"`
	State      DeliveryState `json:"state" example:"sent" enums:"pending,sent,failed,skipped"`
	// Unix time in seconds of the event
	Timestamp int64 `json:"timestamp" example:"1798761600"`
	Attempts  int   `json:"attempts" example:"1"`
	// Unix time in seconds, 0 if there is no further attempt
	NextAttemptAt int64 `json:"nextAttemptAt,omitempty" example:"1798761660"`
	// Unix time in seconds of the last attempt
	LastAttemptAt int64  `json:"lastAttemptAt,omitempty" example:"1798761601"`
	Error         string `json:"error,omitempty" example:"the webhook answered with the status 503"`
}

type target struct {
	id, name string
}

// targetsOf returns who wants an event.
func targetsOf(settings *portainer.NotificationSettings, eventType portainer.NotificationEventType) []target {
	var targets []target

	if settings.Email.Enabled && slices.Contains(settings.Email.Events, eventType) {
		targets = append(targets, target{id: emailTarget, name: "E-mail"})
	}

	for _, webhook := range settings.Webhooks {
		if webhook.Enabled && slices.Contains(webhook.Events, eventType) {
			targets = append(targets, target{id: webhook.ID, name: webhook.Name})
		}
	}

	return targets
}

// Deliveries returns the newest deliveries.
func (s *Service) Deliveries() ([]Delivery, error) {
	deliveries, err := readAll[Delivery](s, deliveriesBucket)
	slices.SortFunc(deliveries, byNewest)

	return deliveries[:min(maxDeliveries, len(deliveries))], err
}

// Retry sends a delivery again that failed or was skipped.
func (s *Service) Retry(id int) error {
	if s == nil {
		return ErrUnavailable
	}

	var delivery Delivery
	if err := s.get(deliveriesBucket, id, &delivery); err != nil {
		return err
	}

	if delivery.State != DeliveryFailed && delivery.State != DeliverySkipped {
		return invalid("only a delivery that failed can be sent again")
	}

	// The worker does not touch a delivery in these states
	delivery.State = DeliveryPending
	delivery.Attempts = 0
	delivery.NextAttemptAt = s.now().Unix()

	if err := s.save(&delivery); err != nil {
		return err
	}

	s.wakeUp()

	return nil
}

func (s *Service) save(delivery *Delivery) error {
	return s.connection.UpdateObject(deliveriesBucket, s.connection.ConvertToKey(delivery.ID), delivery)
}

// deliverDue makes one attempt for all deliveries whose time has come.
func (s *Service) deliverDue(ctx context.Context) {
	deliveries, err := readAll[Delivery](s, deliveriesBucket)
	if err != nil {
		log.Error().Err(err).Msg("failed to read the deliveries of events")

		return
	}

	now := s.now().Unix()

	var wg sync.WaitGroup
	slots := make(chan struct{}, parallel)

	for _, delivery := range deliveries {
		if delivery.State != DeliveryPending || delivery.NextAttemptAt > now {
			continue
		}

		select {
		case <-ctx.Done():
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()

				s.attempt(ctx, &delivery)
			})
		}
	}

	wg.Wait()
}

func (s *Service) attempt(ctx context.Context, delivery *Delivery) {
	settings, err := s.Settings()
	if err != nil {
		log.Error().Err(err).Msg("failed to read the notification settings")

		return
	}

	event, err := s.Event(delivery.EventID)
	if err != nil {
		log.Error().Err(err).Int("event_id", delivery.EventID).Msg("failed to read an event")

		return
	}

	result, skipped := s.send(ctx, &settings, delivery, event)

	// Cut off by the end of Portainer, the next start tries it again
	if ctx.Err() != nil && !result.OK {
		return
	}

	delivery.LastAttemptAt = s.now().Unix()
	delivery.NextAttemptAt = 0
	delivery.Error = truncate(result.Error, maxDetailLength)

	switch {
	case skipped:
		delivery.State = DeliverySkipped
	case result.OK:
		delivery.Attempts++
		delivery.State = DeliverySent
	default:
		delivery.Attempts++
		if delivery.Attempts <= len(retryAfter) {
			delivery.NextAttemptAt = s.now().Add(retryAfter[delivery.Attempts-1]).Unix()
		} else {
			delivery.State = DeliveryFailed
		}

		log.Warn().
			Int("event_id", delivery.EventID).
			Str("target", delivery.TargetName).
			Int("attempts", delivery.Attempts).
			Str("error", delivery.Error).
			Msg("failed to send an event")
	}

	if err := s.save(delivery); err != nil {
		log.Error().Err(err).Msg("failed to store the result of a delivery")
	}
}

// send sends an event with the settings of now, which may have changed since it happened.
func (s *Service) send(ctx context.Context, settings *portainer.NotificationSettings, delivery *Delivery, event *Event) (result TestResult, skipped bool) {
	ctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
	defer cancel()

	if delivery.Target == emailTarget {
		if !settings.Email.Enabled {
			return TestResult{Error: "e-mail is turned off"}, true
		}

		return sendEmail(ctx, &settings.Email, event.Summary, s.emailText(event)), false
	}

	webhook, err := webhookOf(settings, delivery.Target)
	if err != nil {
		return TestResult{Error: "the webhook was removed"}, true
	}

	if !webhook.Enabled {
		return TestResult{Error: "the webhook is turned off"}, true
	}

	return s.callWebhook(ctx, webhook, event, delivery.ID), false
}
