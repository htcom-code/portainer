package notifications

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"slices"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"

	"github.com/google/uuid"
)

const (
	securitySTARTTLS = "starttls"
	securitySSL      = "ssl"
	securityAuto     = "auto"

	formatReference = "reference"
	formatFull      = "full"
	formatSlack     = "slack"
	formatTeams     = "teams"

	defaultFailedCount   = 10
	defaultFailedMinutes = 5

	maxWebhooks   = 20
	maxRecipients = 50
)

// SettingsError is a value that can't be saved or tested.
type SettingsError struct {
	message string
}

func (e *SettingsError) Error() string {
	return e.message
}

func invalid(format string, args ...any) error {
	return &SettingsError{message: fmt.Sprintf(format, args...)}
}

// Settings returns the saved settings with their secrets.
func (s *Service) Settings() (portainer.NotificationSettings, error) {
	settings := portainer.NotificationSettings{
		Email: portainer.NotificationEmail{
			Port:       587,
			Security:   securitySTARTTLS,
			FromName:   "Portainer",
			Recipients: []string{},
			Events:     []portainer.NotificationEventType{},
		},
		Webhooks: []portainer.NotificationWebhook{},
		FailedSignIns: portainer.NotificationFailedSignIns{
			Count:   defaultFailedCount,
			Minutes: defaultFailedMinutes,
		},
	}

	if s == nil {
		return settings, ErrUnavailable
	}

	err := s.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		saved, err := tx.Notification().Settings()
		if tx.IsErrObjectNotFound(err) {
			return nil
		} else if err != nil {
			return err
		}

		settings = *saved

		return nil
	})

	return settings, err
}

// UpdateSettings checks and saves the settings. The password and the secrets that updated
// does not have are kept. With e-mail on, it first connects to a mail server that changed.
func (s *Service) UpdateSettings(ctx context.Context, updated portainer.NotificationSettings) error {
	if s == nil {
		return ErrUnavailable
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()

	current, err := s.Settings()
	if err != nil {
		return err
	}

	email, err := completeEmail(current.Email, updated.Email)
	if err != nil {
		return err
	}

	if updated.Webhooks, err = completeWebhooks(current.Webhooks, updated.Webhooks); err != nil {
		return err
	}

	if f := updated.FailedSignIns; f.Count < 1 || f.Count > 1000 || f.Minutes < 1 || f.Minutes > 1440 {
		return invalid("the number of failed sign-ins must be from 1 to 1000, and the time from 1 to 1440 minutes")
	}

	if email.Enabled && (!current.Email.Enabled || !sameServer(&current.Email, &email)) {
		if result := checkEmail(ctx, &email); !result.OK {
			return invalid("the mail server was not accepted: %s", result.Error)
		}
	}

	updated.Email = email

	return s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return tx.Notification().UpdateSettings(&updated)
	})
}

func sameServer(a, b *portainer.NotificationEmail) bool {
	return a.Host == b.Host && a.Port == b.Port && a.Security == b.Security && a.Username == b.Username && a.Password == b.Password
}

func completeEmail(current, updated portainer.NotificationEmail) (portainer.NotificationEmail, error) {
	updated.Host = strings.TrimSpace(updated.Host)
	updated.Username = strings.TrimSpace(updated.Username)
	updated.FromName = strings.TrimSpace(updated.FromName)
	updated.FromAddress = strings.TrimSpace(updated.FromAddress)

	if updated.Username == "" {
		updated.Password = ""
	} else if updated.Password == "" && current.Password != "" {
		// Otherwise the saved password could be sent to any server
		if updated.Host != current.Host || updated.Username != current.Username {
			return updated, invalid("enter the password again, because the mail server or the user changed")
		}

		updated.Password = current.Password
	}

	if updated.Port < 1 || updated.Port > 65535 {
		return updated, invalid("the port must be from 1 to 65535")
	}

	if !slices.Contains([]string{securitySTARTTLS, securitySSL, securityAuto}, updated.Security) {
		return updated, invalid("the security must be starttls, ssl or auto")
	}

	if strings.ContainsAny(updated.Host, " /@\r\n") {
		return updated, invalid("the mail server must be a host name or an IP address")
	}

	if strings.ContainsAny(updated.FromName, "<>\"\r\n") || len(updated.FromName) > 100 {
		return updated, invalid("the name of the sender must be at most 100 characters without < > \"")
	}

	if updated.FromAddress != "" && !isAddress(updated.FromAddress) {
		return updated, invalid("the address of the sender is not an e-mail address")
	}

	recipients := []string{}
	for _, recipient := range updated.Recipients {
		recipient = strings.TrimSpace(recipient)
		if !isAddress(recipient) {
			return updated, invalid("%q is not an e-mail address", recipient)
		}

		if !slices.Contains(recipients, recipient) {
			recipients = append(recipients, recipient)
		}
	}
	updated.Recipients = recipients

	if len(recipients) > maxRecipients {
		return updated, invalid("at most %d recipients are possible", maxRecipients)
	}

	var err error
	if updated.Events, err = checkEvents(updated.Events); err != nil {
		return updated, err
	}

	if updated.Enabled {
		return updated, usableEmail(&updated)
	}

	return updated, nil
}

// usableEmail checks what is needed to send, but not to save while e-mail is off.
func usableEmail(email *portainer.NotificationEmail) error {
	switch {
	case email.Host == "":
		return invalid("the mail server is missing")
	case email.FromAddress == "":
		return invalid("the address of the sender is missing")
	case len(email.Recipients) == 0:
		return invalid("there is no recipient")
	default:
		return nil
	}
}

func isAddress(value string) bool {
	address, err := mail.ParseAddress(value)

	return err == nil && address.Address == value
}

func completeWebhooks(current, updated []portainer.NotificationWebhook) ([]portainer.NotificationWebhook, error) {
	if len(updated) > maxWebhooks {
		return nil, invalid("at most %d webhooks are possible", maxWebhooks)
	}

	webhooks := make([]portainer.NotificationWebhook, 0, len(updated))
	for _, webhook := range updated {
		i := slices.IndexFunc(current, func(w portainer.NotificationWebhook) bool { return w.ID == webhook.ID })

		switch {
		case webhook.ID == "":
			webhook.ID = uuid.NewString()
			webhook.Secret = rand.Text()
		case i < 0:
			return nil, invalid("the webhook %q does not exist anymore", webhook.Name)
		case slices.ContainsFunc(webhooks, func(w portainer.NotificationWebhook) bool { return w.ID == webhook.ID }):
			return nil, invalid("the webhook %q is there twice", webhook.Name)
		default:
			webhook.Secret = current[i].Secret
		}

		if err := checkWebhook(&webhook); err != nil {
			return nil, err
		}

		webhooks = append(webhooks, webhook)
	}

	return webhooks, nil
}

func checkWebhook(webhook *portainer.NotificationWebhook) error {
	webhook.Name = strings.TrimSpace(webhook.Name)
	webhook.URL = strings.TrimSpace(webhook.URL)

	if webhook.Name == "" || len(webhook.Name) > 100 {
		return invalid("the name of a webhook must have 1 to 100 characters")
	}

	address, err := url.Parse(webhook.URL)
	if err != nil || address.Host == "" || address.Scheme != "http" && address.Scheme != "https" {
		// Without the address, it can contain a key
		return invalid("the address of the webhook %q must start with http:// or https://", webhook.Name)
	}

	if !slices.Contains([]string{formatReference, formatFull, formatSlack, formatTeams}, webhook.Format) {
		return invalid("the format of the webhook %q must be reference, full, slack or teams", webhook.Name)
	}

	webhook.Events, err = checkEvents(webhook.Events)

	return err
}

func checkEvents(events []portainer.NotificationEventType) ([]portainer.NotificationEventType, error) {
	checked := []portainer.NotificationEventType{}
	for _, event := range events {
		if !slices.Contains(eventTypes, event) {
			return nil, invalid("there is no event %q", event)
		}

		if !slices.Contains(checked, event) {
			checked = append(checked, event)
		}
	}

	return checked, nil
}

// Webhook returns a saved webhook with its secret.
func (s *Service) Webhook(id string) (*portainer.NotificationWebhook, error) {
	settings, err := s.Settings()
	if err != nil {
		return nil, err
	}

	return webhookOf(&settings, id)
}

func webhookOf(settings *portainer.NotificationSettings, id string) (*portainer.NotificationWebhook, error) {
	for i := range settings.Webhooks {
		if settings.Webhooks[i].ID == id {
			return &settings.Webhooks[i], nil
		}
	}

	return nil, ErrNotFound
}

// RenewWebhookSecret replaces the secret of a webhook and returns the new one.
func (s *Service) RenewWebhookSecret(id string) (string, error) {
	if s == nil {
		return "", ErrUnavailable
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()

	settings, err := s.Settings()
	if err != nil {
		return "", err
	}

	webhook, err := webhookOf(&settings, id)
	if err != nil {
		return "", err
	}

	webhook.Secret = rand.Text()

	return webhook.Secret, s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return tx.Notification().UpdateSettings(&settings)
	})
}

// TestEmail sends a message with settings that are not saved.
func (s *Service) TestEmail(ctx context.Context, email portainer.NotificationEmail) (TestResult, error) {
	current, err := s.Settings()
	if err != nil {
		return TestResult{}, err
	}

	if email, err = completeEmail(current.Email, email); err != nil {
		return TestResult{}, err
	}

	if err := usableEmail(&email); err != nil {
		return TestResult{}, err
	}

	return sendEmail(ctx, &email, "Test message", "This is a test message of Portainer. Notifications by e-mail work."), nil
}

// TestWebhook calls a webhook with settings that are not saved.
func (s *Service) TestWebhook(ctx context.Context, webhook portainer.NotificationWebhook) (TestResult, error) {
	webhook.Secret = ""
	if webhook.ID != "" {
		saved, err := s.Webhook(webhook.ID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return TestResult{}, err
		} else if err == nil {
			webhook.Secret = saved.Secret
		}
	}

	if err := checkWebhook(&webhook); err != nil {
		return TestResult{}, err
	}

	event := Event{
		Type:      testEvent,
		Timestamp: s.now().Unix(),
		Summary:   "This is a test call of Portainer",
	}

	return s.callWebhook(ctx, &webhook, &event, 0), nil
}
