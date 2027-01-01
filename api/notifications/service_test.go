package notifications

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/pkg/fips"

	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/require"
)

func init() {
	fips.InitFIPS(false)
}

// clock is a time that the test sets.
type clock struct {
	time time.Time
}

func newService(t *testing.T) (*Service, *clock) {
	t.Helper()

	_, store := datastore.MustNewTestStore(t, true, false)

	service, err := Open(t.TempDir(), nil, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.connection.Close()) })

	c := &clock{time: time.Now()}
	service.now = func() time.Time { return c.time }

	return service, c
}

type call struct {
	header http.Header
	body   []byte
}

// receiver is a webhook that answers with status.
type receiver struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	calls  []call
}

func newReceiver(t *testing.T) *receiver {
	t.Helper()

	r := &receiver{status: http.StatusOK}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)

		r.mu.Lock()
		defer r.mu.Unlock()

		r.calls = append(r.calls, call{header: request.Header, body: body})
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(r.status)
	}))
	t.Cleanup(r.Close)

	return r
}

func saveWebhook(t *testing.T, service *Service, address, format string, events ...portainer.NotificationEventType) *portainer.NotificationWebhook {
	t.Helper()

	settings, err := service.Settings()
	require.NoError(t, err)

	settings.Webhooks = append(settings.Webhooks, portainer.NotificationWebhook{Name: "test", Enabled: true, URL: address, Format: format, Events: events})
	require.NoError(t, service.UpdateSettings(t.Context(), settings))

	settings, err = service.Settings()
	require.NoError(t, err)

	return &settings.Webhooks[len(settings.Webhooks)-1]
}

func setPublicURL(t *testing.T, service *Service, address string) {
	t.Helper()

	require.NoError(t, service.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		settings, err := tx.Settings().Settings()
		if err != nil {
			return err
		}

		settings.PublicURL = address

		return tx.Settings().UpdateSettings(settings)
	}))
}

func TestWebhookGetsReference(t *testing.T) {
	service, _ := newService(t)
	setPublicURL(t, service, "https://example.com/portainer")
	receiver := newReceiver(t)
	webhook := saveWebhook(t, service, receiver.URL, formatReference, RedeployFailed)

	service.PublishRedeploy("stack", "web", "production", "abc", true)
	// Not chosen
	service.PublishRedeploy("stack", "web", "production", "abc", false)
	service.deliverDue(t.Context())

	require.Len(t, receiver.calls, 1)
	sent := receiver.calls[0]
	require.Equal(t, "sha256="+signature(webhook.Secret, sent.body), sent.header.Get("X-Hub-Signature-256"))
	require.Equal(t, "redeploy.failed", sent.header.Get("X-Portainer-Event"))
	// What happened stays in Portainer
	require.NotContains(t, string(sent.body), "production")

	var body reference
	require.NoError(t, json.Unmarshal(sent.body, &body))
	require.Equal(t, "https://example.com/portainer/api/notifications/webhooks/"+webhook.ID+"/events/1", body.URL)

	event, err := service.Event(body.ID)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"stack": "web", "environment": "production", "commit": "abc"}, event.Details)

	// Both are stored, and nothing is sent twice
	events, err := service.Events(1, 0, nil)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Equal(t, RedeploySucceeded, events[0].Type)

	service.deliverDue(t.Context())
	require.Len(t, receiver.calls, 1)
}

func TestWebhookFormats(t *testing.T) {
	service, _ := newService(t)

	for format, expected := range map[string]string{
		formatFull:  `"details":{"user":"\u003c!channel\u003e"}`,
		formatSlack: `user: \u0026lt;!channel\u0026gt;`,
		formatTeams: `application/vnd.microsoft.card.adaptive`,
	} {
		t.Run(format, func(t *testing.T) {
			receiver := newReceiver(t)
			webhook := portainer.NotificationWebhook{Name: "test", URL: receiver.URL, Format: format}

			result := service.callWebhook(t.Context(), &webhook, &Event{ID: 1, Type: UserAwaitingApproval, Details: map[string]string{"user": "<!channel>"}}, 1)
			require.True(t, result.OK, result.Error)
			require.Contains(t, string(receiver.calls[0].body), expected)
		})
	}
}

func TestRetries(t *testing.T) {
	service, clock := newService(t)
	receiver := newReceiver(t)
	// A redirect is not followed and counts as a failure
	receiver.status = http.StatusFound
	saveWebhook(t, service, receiver.URL, formatReference, BackupFailed)

	service.Publish(BackupFailed, "failed", nil)
	service.deliverDue(t.Context())

	for i, wait := range retryAfter {
		require.Len(t, receiver.calls, i+1)

		clock.time = clock.time.Add(wait - time.Second)
		service.deliverDue(t.Context())
		require.Len(t, receiver.calls, i+1, "too early")

		clock.time = clock.time.Add(time.Second)
		service.deliverDue(t.Context())
	}

	deliveries, err := service.Deliveries()
	require.NoError(t, err)
	require.Len(t, deliveries, 1)
	require.Equal(t, DeliveryFailed, deliveries[0].State)
	require.Equal(t, "the webhook answered with the status 302", deliveries[0].Error)

	clock.time = clock.time.Add(24 * time.Hour)
	service.deliverDue(t.Context())
	require.Len(t, receiver.calls, 6)

	receiver.status = http.StatusNoContent
	require.NoError(t, service.Retry(deliveries[0].ID))
	service.deliverDue(t.Context())

	deliveries, err = service.Deliveries()
	require.NoError(t, err)
	require.Equal(t, DeliverySent, deliveries[0].State)
	require.Empty(t, deliveries[0].Error)

	// Every attempt is the same delivery for the receiver
	for _, call := range receiver.calls {
		require.Equal(t, "1", call.header.Get("X-Portainer-Delivery"))
	}

	_, isSettingsError := service.Retry(deliveries[0].ID).(*SettingsError) //nolint:errorlint
	require.True(t, isSettingsError)
}

func TestTargetTurnedOff(t *testing.T) {
	service, _ := newService(t)
	receiver := newReceiver(t)
	saveWebhook(t, service, receiver.URL, formatReference, BackupFailed)
	service.Publish(BackupFailed, "failed", nil)

	settings, err := service.Settings()
	require.NoError(t, err)
	settings.Webhooks[0].Enabled = false
	require.NoError(t, service.UpdateSettings(t.Context(), settings))

	service.deliverDue(t.Context())
	require.Empty(t, receiver.calls)

	deliveries, err := service.Deliveries()
	require.NoError(t, err)
	require.Equal(t, DeliverySkipped, deliveries[0].State)
}

func TestObserveEnvironment(t *testing.T) {
	service, _ := newService(t)
	endpoint := &portainer.Endpoint{ID: 3, Name: "production"}

	for _, down := range []bool{false, true, true, false, false} {
		service.ObserveEnvironment(endpoint, down)
	}

	events, err := service.Events(0, 0, nil)
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Equal(t, EnvironmentDown, events[0].Type)
	require.Equal(t, EnvironmentUp, events[1].Type)
}

func TestObserveFailedSignIn(t *testing.T) {
	service, clock := newService(t)
	events := func() int {
		events, err := service.Events(0, 0, nil)
		require.NoError(t, err)

		return len(events)
	}

	// Spread over more than the period
	for range 20 {
		service.ObserveFailedSignIn("192.0.2.1")
		clock.time = clock.time.Add(time.Minute)
	}
	require.Zero(t, events())

	clock.time = clock.time.Add(time.Hour)
	for range 100 {
		service.ObserveFailedSignIn("192.0.2.1")
	}
	require.Equal(t, 1, events())

	clock.time = clock.time.Add(5 * time.Minute)
	for range 10 {
		service.ObserveFailedSignIn("192.0.2.1")
	}
	require.Equal(t, 2, events())
}

func TestRemoveOld(t *testing.T) {
	service, clock := newService(t)

	service.Publish(BackupFailed, "old", map[string]string{"error": "x"})
	clock.time = clock.time.Add(retention + time.Minute)
	service.Publish(BackupFailed, "new", nil)
	service.removeOld()

	events, err := service.Events(0, 0, nil)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Equal(t, 2, events[0].ID)
}

func TestNilService(t *testing.T) {
	service := FromContext(t.Context())

	service.Publish(BackupFailed, "failed", nil)
	service.ObserveEnvironment(&portainer.Endpoint{}, true)
	service.ObserveFailedSignIn("")
	service.PublishRedeploy("stack", "web", "", "", true)

	_, err := service.Events(0, 0, nil)
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestUpdateSettings(t *testing.T) {
	service, _ := newService(t)
	server := &mailServer{}
	port := server.start(t)

	settings, err := service.Settings()
	require.NoError(t, err)
	settings.Email = emailTo(port, securityAuto)
	settings.Email.Events = []portainer.NotificationEventType{BackupFailed}

	refuse := func(name string, change func(*portainer.NotificationSettings)) {
		t.Helper()

		changed := settings
		change(&changed)
		err := service.UpdateSettings(t.Context(), changed)
		require.Error(t, err, name)
		_, ok := err.(*SettingsError) //nolint:errorlint
		require.True(t, ok, "%s: %v", name, err)
	}

	refuse("sign-in", func(s *portainer.NotificationSettings) { s.Email.Password = "wrong" })
	refuse("recipient", func(s *portainer.NotificationSettings) { s.Email.Recipients = []string{"Name <a@example.com>"} })
	refuse("no recipient", func(s *portainer.NotificationSettings) { s.Email.Recipients = nil })
	refuse("event", func(s *portainer.NotificationSettings) { s.Email.Events = []portainer.NotificationEventType{"other"} })
	refuse("webhook address", func(s *portainer.NotificationSettings) {
		s.Webhooks = []portainer.NotificationWebhook{{Name: "x", URL: "file:///etc/passwd", Format: formatFull}}
	})
	refuse("unknown webhook", func(s *portainer.NotificationSettings) {
		s.Webhooks = []portainer.NotificationWebhook{{ID: "x", Name: "x", URL: "https://example.com", Format: formatFull}}
	})

	require.NoError(t, service.UpdateSettings(t.Context(), settings))

	// The password stays, but does not go to another server
	settings.Email.Password = ""
	require.NoError(t, service.UpdateSettings(t.Context(), settings))
	saved, err := service.Settings()
	require.NoError(t, err)
	require.Equal(t, "secret", saved.Email.Password)
	refuse("other server", func(s *portainer.NotificationSettings) { s.Email.Host = "localhost" })

	service.Publish(BackupFailed, "The backup failed", map[string]string{"bucket": "backups"})
	service.deliverDue(t.Context())
	require.Len(t, server.messages, 1)
	require.Contains(t, server.messages[0], "bucket: backups")

	// Turned off, it can be saved without a mail server
	settings.Email.Enabled = false
	settings.Email.Username = ""
	settings.Email.Host = ""
	require.NoError(t, service.UpdateSettings(t.Context(), settings))
}
