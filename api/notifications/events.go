package notifications

import (
	"slices"

	portainer "github.com/portainer/portainer/api"
)

// The events that can be chosen.
const (
	BackupFailed         portainer.NotificationEventType = "backup.failed"
	RedeploySucceeded    portainer.NotificationEventType = "redeploy.succeeded"
	RedeployFailed       portainer.NotificationEventType = "redeploy.failed"
	EnvironmentDown      portainer.NotificationEventType = "environment.down"
	EnvironmentUp        portainer.NotificationEventType = "environment.up"
	SignInsFailed        portainer.NotificationEventType = "signin.failures"
	UserAwaitingApproval portainer.NotificationEventType = "user.pending"

	// testEvent is only sent by a test and never stored.
	testEvent portainer.NotificationEventType = "test"
)

var eventTypes = []portainer.NotificationEventType{
	BackupFailed,
	RedeploySucceeded,
	RedeployFailed,
	EnvironmentDown,
	EnvironmentUp,
	SignInsFailed,
	UserAwaitingApproval,
}

// Event is something that happened in Portainer.
type Event struct {
	// ID grows with every event, and is never used again
	ID   int                             `json:"id" example:"12"`
	Type portainer.NotificationEventType `json:"type" example:"redeploy.failed"`
	// Unix time in seconds
	Timestamp int64 `json:"timestamp" example:"1798761600"`
	// One sentence for people
	Summary string `json:"summary" example:"The automatic redeployment of web failed"`
	// More about the event. The keys depend on the type
	Details map[string]string `json:"details,omitempty" example:"stack:web,environment:production"`
}

// detailKeys returns the keys of the details in a fixed order.
func (e *Event) detailKeys() []string {
	keys := make([]string, 0, len(e.Details))
	for key := range e.Details {
		keys = append(keys, key)
	}

	slices.Sort(keys)

	return keys
}
