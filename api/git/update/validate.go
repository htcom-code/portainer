package update

import (
	"regexp"
	"time"

	portainer "github.com/portainer/portainer/api"
	httperrors "github.com/portainer/portainer/api/http/errors"
	"github.com/portainer/portainer/pkg/validate"
)

var variableNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidateWebhookVariables checks the names of the variables that a webhook call may set.
func ValidateWebhookVariables(names []string) error {
	for _, name := range names {
		if !variableNamePattern.MatchString(name) {
			return httperrors.NewInvalidPayloadError("invalid name in WebhookVariables")
		}
	}

	return nil
}

func ValidateAutoUpdateSettings(autoUpdate *portainer.AutoUpdateSettings) error {
	if autoUpdate == nil {
		return nil
	}

	if autoUpdate.Webhook == "" && autoUpdate.Interval == "" {
		return httperrors.NewInvalidPayloadError("Webhook or Interval must be provided")
	}

	if autoUpdate.Webhook != "" && !validate.IsUUID(autoUpdate.Webhook) {
		return httperrors.NewInvalidPayloadError("invalid Webhook format")
	}

	if err := ValidateWebhookVariables(autoUpdate.WebhookVariables); err != nil {
		return err
	}

	if autoUpdate.Interval == "" {
		return nil
	}

	if d, err := time.ParseDuration(autoUpdate.Interval); err != nil {
		return httperrors.NewInvalidPayloadError("invalid Interval format")
	} else if d < time.Minute {
		return httperrors.NewInvalidPayloadError("interval must be at least 1 minute")
	}

	return nil
}
