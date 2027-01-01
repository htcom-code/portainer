package auth

import (
	"context"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/notifications"
	"github.com/portainer/portainer/pkg/libhttp"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
)

type loginAttemptKey struct{}

// loginAttempt is what a login handler finds out about the user it signs in.
type loginAttempt struct {
	method   portainer.AuthenticationMethod
	userID   portainer.UserID
	username string
}

// attemptOf returns the attempt that recordLogin follows. Outside of it the result
// is of no use, but safe to write to.
func attemptOf(r *http.Request) *loginAttempt {
	if attempt, ok := r.Context().Value(loginAttemptKey{}).(*loginAttempt); ok {
		return attempt
	}

	return &loginAttempt{}
}

func (attempt *loginAttempt) setUser(user *portainer.User) {
	attempt.userID = user.ID
	attempt.username = user.Username
}

// recordLogin records the outcome of a login handler.
func (handler *Handler) recordLogin(next httperror.LoggerHandler) httperror.LoggerHandler {
	return func(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
		attempt := &loginAttempt{}

		httpErr := next(w, r.WithContext(context.WithValue(r.Context(), loginAttemptKey{}, attempt)))

		// Not an attempt to sign in, the request could not even be read
		if httpErr != nil && httpErr.StatusCode == http.StatusBadRequest {
			return httpErr
		}

		event := audit.AuthSuccess
		if httpErr != nil {
			event = audit.AuthFailure
		}

		handler.AuditService.RecordAuth(audit.AuthLog{
			Type:     event,
			Context:  attempt.method,
			UserID:   attempt.userID,
			Username: attempt.username,
			Origin:   libhttp.ClientIP(r, handler.TrustedProxies),
		})

		if event == audit.AuthFailure {
			notifications.FromContext(r.Context()).ObserveFailedSignIn(libhttp.ClientIP(r, handler.TrustedProxies))
		}

		return httpErr
	}
}
