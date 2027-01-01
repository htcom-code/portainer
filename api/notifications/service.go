// Package notifications stores what happens in Portainer and sends it by e-mail and to
// webhooks.
//
// Events and deliveries are kept in a database of their own. So the IDs of the events go
// on growing when a backup is restored, and a receiver that reads all events after the
// last one it knows misses none.
package notifications

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/database/boltdb"
	"github.com/portainer/portainer/api/dataservices"
	dserrors "github.com/portainer/portainer/api/dataservices/errors"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/logs"

	"github.com/rs/zerolog/log"
)

const (
	directory          = "notifications"
	eventsBucket       = "events"
	deliveriesBucket   = "deliveries"
	environmentsBucket = "environments"

	// retention is how long events and deliveries are kept.
	retention = 90 * 24 * time.Hour

	maxSummaryLength = 512
	maxDetailLength  = 1024

	// MaxPageSize is the largest number of events that are returned at once.
	MaxPageSize = 1000
)

// ErrUnavailable is returned when the database of the notifications could not be opened.
var ErrUnavailable = errors.New("the notification database is not available")

// ErrNotFound is returned for an event, a delivery or a webhook that does not exist.
var ErrNotFound = errors.New("not found")

// Service stores the events and sends them. A nil Service is valid and does nothing, so
// that a damaged database does not keep Portainer from starting.
type Service struct {
	connection *boltdb.DbConnection
	dataStore  dataservices.DataStore
	now        func() time.Time
	wake       chan struct{}
	signIns    failedSignIns

	// settingsMu keeps two updates from undoing each other
	settingsMu sync.Mutex
}

// Open opens the database below dataPath. It is encrypted when a key is given, like the
// main database.
func Open(dataPath string, encryptionKey []byte, dataStore dataservices.DataStore) (*Service, error) {
	path := filesystem.JoinPaths(dataPath, directory)
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create the notification directory: %w", err)
	}

	connection := &boltdb.DbConnection{Path: path, EncryptionKey: encryptionKey}
	if err := connection.SetEncrypted(encryptionKey != nil); err != nil {
		return nil, err
	}

	if err := connection.Open(); err != nil {
		return nil, fmt.Errorf("failed to open the notification database: %w", err)
	}

	for _, bucket := range []string{eventsBucket, deliveriesBucket, environmentsBucket} {
		if err := connection.SetServiceName(bucket); err != nil {
			return nil, errors.Join(err, connection.Close())
		}
	}

	return &Service{
		connection: connection,
		dataStore:  dataStore,
		now:        time.Now,
		wake:       make(chan struct{}, 1),
	}, nil
}

// Run sends what is due until ctx ends, and then closes the database.
func (s *Service) Run(ctx context.Context) {
	defer logs.CloseAndLogErr(s.connection)

	due := time.NewTicker(deliveryInterval)
	defer due.Stop()

	cleanup := time.NewTicker(time.Hour)
	defer cleanup.Stop()

	s.removeOld()

	for {
		// Also at the start, for what was left when Portainer was stopped
		s.deliverDue(ctx)

		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-due.C:
		case <-cleanup.C:
			s.removeOld()
		}
	}
}

// Publish stores an event and sends it to everyone who wants it. It does not wait for
// that. A failure is logged and not returned: what happened does not depend on it.
//
// It reads the settings, so it must not be called within a transaction.
func (s *Service) Publish(eventType portainer.NotificationEventType, summary string, details map[string]string) {
	if s == nil {
		return
	}

	settings, err := s.Settings()
	if err != nil {
		log.Error().Err(err).Str("event", string(eventType)).Msg("failed to read the notification settings")
	}

	event := Event{
		Type:      eventType,
		Timestamp: s.now().Unix(),
		Summary:   truncate(summary, maxSummaryLength),
		Details:   make(map[string]string, len(details)),
	}
	for key, value := range details {
		if value != "" {
			event.Details[key] = truncate(value, maxDetailLength)
		}
	}

	// Together, so that no event is stored without its deliveries
	if err := s.connection.UpdateTx(func(tx portainer.Transaction) error {
		if err := tx.CreateObject(eventsBucket, func(id uint64) (int, any) {
			event.ID = int(id)

			return event.ID, &event
		}); err != nil {
			return err
		}

		for _, target := range targetsOf(&settings, eventType) {
			if err := tx.CreateObject(deliveriesBucket, func(id uint64) (int, any) {
				return int(id), &Delivery{
					ID:            int(id),
					EventID:       event.ID,
					EventType:     eventType,
					Target:        target.id,
					TargetName:    target.name,
					State:         DeliveryPending,
					Timestamp:     event.Timestamp,
					NextAttemptAt: event.Timestamp,
				}
			}); err != nil {
				return err
			}
		}

		return nil
	}); err != nil {
		log.Error().Err(err).Str("event", string(eventType)).Msg("failed to store an event")

		return
	}

	s.wakeUp()
}

func (s *Service) wakeUp() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Event returns one event.
func (s *Service) Event(id int) (*Event, error) {
	if s == nil {
		return nil, ErrUnavailable
	}

	var event Event
	if err := s.get(eventsBucket, id, &event); err != nil {
		return nil, err
	}

	return &event, nil
}

// Events returns the oldest events after the one with the given ID. Without types, it
// returns those of every type.
func (s *Service) Events(after, limit int, types []portainer.NotificationEventType) ([]Event, error) {
	events, err := readAll[Event](s, eventsBucket)
	if err != nil {
		return nil, err
	}

	events = slices.DeleteFunc(events, func(event Event) bool {
		return event.ID <= after || len(types) > 0 && !slices.Contains(types, event.Type)
	})

	if limit <= 0 || limit > MaxPageSize {
		limit = MaxPageSize
	}

	return events[:min(limit, len(events))], nil
}

func (s *Service) get(bucket string, id int, object any) error {
	err := s.connection.GetObject(bucket, s.connection.ConvertToKey(id), object)
	if errors.Is(err, dserrors.ErrObjectNotFound) {
		return ErrNotFound
	}

	return err
}

// readAll returns the objects of a bucket in the order of their IDs.
func readAll[T any](s *Service, bucket string) ([]T, error) {
	if s == nil {
		return nil, ErrUnavailable
	}

	objects := []T{}
	err := s.connection.GetAll(bucket, new(T), func(object any) (any, error) {
		value, ok := object.(*T)
		if !ok {
			return nil, fmt.Errorf("unexpected object in the %s bucket: %T", bucket, object)
		}

		objects = append(objects, *value)

		return new(T), nil
	})

	return objects, err
}

func (s *Service) removeOld() {
	limit := s.now().Add(-retention).Unix()

	if err := s.connection.UpdateTx(func(tx portainer.Transaction) error {
		if err := tx.DeleteAllObjects(eventsBucket, &Event{}, func(object any) (int, bool) {
			event, ok := object.(*Event)
			if !ok {
				return 0, false
			}

			return event.ID, event.Timestamp < limit
		}); err != nil {
			return err
		}

		return tx.DeleteAllObjects(deliveriesBucket, &Delivery{}, func(object any) (int, bool) {
			delivery, ok := object.(*Delivery)
			if !ok {
				return 0, false
			}

			return delivery.ID, delivery.Timestamp < limit
		})
	}); err != nil {
		log.Error().Err(err).Msg("failed to remove old events")
	}
}

// environmentState is what was last reported about an environment.
type environmentState struct {
	Down bool `json:"down"`
}

// ObserveEnvironment publishes an event when an environment went down or came back. What
// was last reported is stored, so that a restart does not repeat it.
func (s *Service) ObserveEnvironment(endpoint *portainer.Endpoint, down bool) {
	if s == nil {
		return
	}

	var state environmentState
	if err := s.get(environmentsBucket, int(endpoint.ID), &state); err != nil && !errors.Is(err, ErrNotFound) {
		log.Error().Err(err).Int("endpoint_id", int(endpoint.ID)).Msg("failed to read the last known state of an environment")

		return
	}

	if state.Down == down {
		return
	}

	if err := s.connection.UpdateObject(environmentsBucket, s.connection.ConvertToKey(int(endpoint.ID)), environmentState{Down: down}); err != nil {
		log.Error().Err(err).Int("endpoint_id", int(endpoint.ID)).Msg("failed to store the state of an environment")

		return
	}

	details := map[string]string{
		"environment":   endpoint.Name,
		"environmentId": strconv.Itoa(int(endpoint.ID)),
	}

	if down {
		s.Publish(EnvironmentDown, "The environment "+endpoint.Name+" is down", details)
	} else {
		s.Publish(EnvironmentUp, "The environment "+endpoint.Name+" is up again", details)
	}
}

// failedSignIns are the recent failures.
type failedSignIns struct {
	mu         sync.Mutex
	times      []time.Time
	quietUntil time.Time
}

// ObserveFailedSignIn publishes an event when too many sign-ins fail in a short time. It
// then stays quiet for the same time, so that an attack does not flood the receivers.
func (s *Service) ObserveFailedSignIn(origin string) {
	if s == nil {
		return
	}

	settings, err := s.Settings()
	if err != nil {
		log.Error().Err(err).Msg("failed to read the notification settings")

		return
	}

	count, minutes := settings.FailedSignIns.Count, settings.FailedSignIns.Minutes
	if !s.signIns.add(s.now(), count, time.Duration(minutes)*time.Minute) {
		return
	}

	s.Publish(SignInsFailed, fmt.Sprintf("%d sign-ins failed within %d minutes", count, minutes), map[string]string{
		"count":      strconv.Itoa(count),
		"minutes":    strconv.Itoa(minutes),
		"lastOrigin": origin,
	})
}

// add tells whether this failure is the one that makes too many.
func (f *failedSignIns) add(now time.Time, count int, period time.Duration) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	if now.Before(f.quietUntil) {
		return false
	}

	f.times = slices.DeleteFunc(f.times, func(t time.Time) bool { return now.Sub(t) >= period })
	f.times = append(f.times, now)

	if len(f.times) < count {
		return false
	}

	f.times = nil
	f.quietUntil = now.Add(period)

	return true
}

// PublishRedeploy publishes the result of a redeployment that nobody is waiting for. The
// error is not part of it, it can contain what is deployed.
func (s *Service) PublishRedeploy(kind, name, environment, commit string, failed bool) {
	details := map[string]string{kind: name, "environment": environment, "commit": commit}

	if failed {
		s.Publish(RedeployFailed, fmt.Sprintf("The automatic redeployment of the %s %s failed", kind, name), details)
	} else {
		s.Publish(RedeploySucceeded, fmt.Sprintf("The %s %s was redeployed automatically", kind, name), details)
	}
}

type contextKey struct{}

// WithService returns a context for redeployments whose result is published.
func WithService(ctx context.Context, service *Service) context.Context {
	return context.WithValue(ctx, contextKey{}, service)
}

// FromContext returns the service of WithService. It is nil, which is a valid service, if
// there is none.
func FromContext(ctx context.Context) *Service {
	service, _ := ctx.Value(contextKey{}).(*Service)

	return service
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}

	runes := []rune(value)
	for len(string(runes)) > limit {
		runes = runes[:min(len(runes)-1, limit)]
	}

	return string(runes)
}

func byNewest(a, b Delivery) int {
	return cmp.Compare(b.ID, a.ID)
}
