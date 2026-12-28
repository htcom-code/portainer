package security

import (
	"errors"
	"net/http"

	"github.com/portainer/portainer/api/http/ratelimit"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
)

// WebhookCallsPerSecond and WebhookCallBurst bound the calls of one address to all
// webhooks. The burst leaves room for a pipeline that deploys many stacks at once.
const (
	WebhookCallsPerSecond = 2
	WebhookCallBurst      = 60
)

// CheckWebhookRate refuses a webhook call from an address that sends too many.
func CheckWebhookRate(w http.ResponseWriter, r *http.Request, limiter *ratelimit.Limiter) *httperror.HandlerError {
	if limiter.Allow(w, r) {
		return nil
	}

	return httperror.NewError(http.StatusTooManyRequests, "Webhook call refused", errors.New("too many webhook calls from this address"))
}
