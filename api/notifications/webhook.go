package notifications

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/logs"
	"github.com/portainer/portainer/pkg/libhttp/ssrf"

	"github.com/rs/zerolog/log"
	"github.com/segmentio/encoding/json"
)

const webhookTimeout = 15 * time.Second

// webhookClient is made when it is first used, because the allow list for outgoing
// connections is only set up after the start.
var webhookClient = sync.OnceValue(newWebhookClient)

// reference is what a webhook gets: that something happened, and where to read it.
type reference struct {
	ID        int                             `json:"id"`
	Type      portainer.NotificationEventType `json:"type"`
	Timestamp int64                           `json:"timestamp"`
	// URL returns the event for a GET request with the secret in the header X-Webhook-Secret
	URL string `json:"url,omitempty"`
	// Event is only there in the format full
	Event *Event `json:"event,omitempty"`
}

func (s *Service) callWebhook(ctx context.Context, webhook *portainer.NotificationWebhook, event *Event, deliveryID int) TestResult {
	started := time.Now()

	err := s.postToWebhook(ctx, webhook, event, deliveryID)

	result := TestResult{OK: err == nil, Milliseconds: time.Since(started).Milliseconds()}
	if err != nil {
		result.Step = stepSend
		result.Error = err.Error()
	}

	return result
}

func (s *Service) postToWebhook(ctx context.Context, webhook *portainer.NotificationWebhook, event *Event, deliveryID int) error {
	body, err := json.Marshal(s.webhookBody(webhook, event))
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address of the webhook is not valid")
	}

	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "Portainer")
	request.Header.Set("X-Portainer-Event", string(event.Type))
	// The same for every attempt, so that a receiver can tell a repeated call
	request.Header.Set("X-Portainer-Delivery", strconv.Itoa(deliveryID))

	if webhook.Secret != "" {
		request.Header.Set("X-Hub-Signature-256", "sha256="+signature(webhook.Secret, body))
	}

	response, err := webhookClient().Do(request) //nolint:bodyclose // closed below, by CloseAndLogErr
	if err != nil {
		// Without the address that the error names, it can contain a key
		if urlError, ok := errors.AsType[*url.Error](err); ok {
			err = urlError.Err
		}

		return fmt.Errorf("the webhook could not be reached: %w", err)
	}
	defer logs.CloseAndLogErr(response.Body)

	// So that the connection can be used again
	_, _ = io.CopyN(io.Discard, response.Body, 64<<10)

	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("the webhook answered with the status %d", response.StatusCode)
	}

	return nil
}

// signature is the one that GitHub uses, for which receivers often have a check.
func signature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)

	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Service) webhookBody(webhook *portainer.NotificationWebhook, event *Event) any {
	switch webhook.Format {
	case formatSlack:
		return map[string]string{"text": slackText(event)}
	case formatTeams:
		return teamsCard(event)
	}

	body := reference{ID: event.ID, Type: event.Type, Timestamp: event.Timestamp}
	if address := s.publicURL(); address != "" && event.ID != 0 {
		body.URL = fmt.Sprintf("%s/api/notifications/webhooks/%s/events/%d", address, webhook.ID, event.ID)
	}

	if webhook.Format == formatFull {
		body.Event = event
	}

	return body
}

// slackText escapes the characters with which Slack marks links and mentions.
func slackText(event *Event) string {
	var text strings.Builder

	text.WriteString(event.Summary)
	for _, key := range event.detailKeys() {
		text.WriteString("\n• " + key + ": " + event.Details[key])
	}

	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text.String())
}

// teamsCard is the message that the workflow webhooks of Teams expect.
func teamsCard(event *Event) any {
	facts := []map[string]string{}
	for _, key := range event.detailKeys() {
		facts = append(facts, map[string]string{"title": key, "value": event.Details[key]})
	}

	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard",
				"version": "1.4",
				"body": []any{
					map[string]any{"type": "TextBlock", "text": event.Summary, "weight": "Bolder", "wrap": true},
					map[string]any{"type": "FactSet", "facts": facts},
				},
			},
		}},
	}
}

// publicURL returns the address of Portainer without a slash at the end, or nothing.
func (s *Service) publicURL() string {
	var address string

	if err := s.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		settings, err := tx.Settings().Settings()
		if err == nil {
			address = strings.TrimRight(settings.PublicURL, "/")
		}

		return err
	}); err != nil {
		log.Warn().Err(err).Msg("failed to read the public URL")
	}

	return address
}

// AuthorizeWebhook returns the webhook if secret is the one of it. Nobody can tell a wrong
// secret from a webhook that does not exist.
func (s *Service) AuthorizeWebhook(id, secret string) (*portainer.NotificationWebhook, error) {
	webhook, err := s.Webhook(id)
	if err != nil {
		return nil, err
	}

	if !webhook.Enabled || webhook.Secret == "" || subtle.ConstantTimeCompare([]byte(webhook.Secret), []byte(secret)) != 1 {
		return nil, ErrNotFound
	}

	return webhook, nil
}

// newWebhookClient returns a client that does not follow redirects: they would take the
// call to an address that nobody entered, and turn it into a GET.
func newWebhookClient() *http.Client {
	return &http.Client{
		Transport: ssrf.NewTransport(nil),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
