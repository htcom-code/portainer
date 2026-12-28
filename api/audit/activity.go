package audit

import (
	"cmp"
	"context"
	"strings"

	portainer "github.com/portainer/portainer/api"

	"github.com/rs/zerolog/log"
)

const (
	activityLogsBucket = "activity_logs"

	maxActionLength = 512
	maxValuesLength = 4096
)

// Channel is the way a request came in.
type Channel string

const (
	// ChannelUI is a browser session, or a script that signs in with a password.
	ChannelUI Channel = "ui"
	// ChannelAPI is an API key.
	ChannelAPI Channel = "api"
	// ChannelMCP is a tool call of an MCP client.
	ChannelMCP Channel = "mcp"
	// ChannelWebhook is a call without a user, to a webhook URL.
	ChannelWebhook Channel = "webhook"
	// ChannelKubeconfig is a kubeconfig that Portainer handed out.
	ChannelKubeconfig Channel = "kubeconfig"
	// ChannelGitOps is an update that Portainer starts itself, because a Git repository changed.
	ChannelGitOps Channel = "gitops"
)

// ActivityLog is one request to the API.
type ActivityLog struct {
	ID        int   `json:"id" example:"1"`
	Timestamp int64 `json:"timestamp" example:"1766824800"`
	// UserID is 0 for the call of a webhook. An automatic redeployment has the user in whose name it runs
	UserID   portainer.UserID `json:"userId" example:"1"`
	Username string           `json:"username" example:"admin"`
	// Context is the name of the environment, if the request is about one
	Context string `json:"context" example:"production"`
	// Action is the method and the path of the request, or a text for an automatic redeployment
	Action string `json:"action" example:"POST /stacks/1/stop"`
	// Values is the JSON body with its text masked, if the settings say that it is recorded.
	// It is cut off when it is long.
	Values string `json:"values,omitempty" example:"{\"Prune\":true}"`
	// Status is the HTTP status of the response. An automatic redeployment has 200 or 500
	Status  int     `json:"status" example:"200"`
	Channel Channel `json:"channel" example:"ui" enums:"ui,api,mcp,webhook,kubeconfig,gitops"`
	// Tool is the name of the MCP tool
	Tool string `json:"tool,omitempty" example:"StackStop"`
	// APIKeyID and APIKeyName are those of the API key that was used
	APIKeyID   portainer.APIKeyID `json:"apiKeyId,omitempty" example:"1"`
	APIKeyName string             `json:"apiKeyName,omitempty" example:"ci"`
	// Origin is the address of the client
	Origin string `json:"origin" example:"192.0.2.10"`
}

// ActivityLogQuery selects activity logs. The zero value selects all, oldest first.
type ActivityLogQuery struct {
	// After and Before are Unix times in seconds, 0 for no limit
	After, Before int64
	// Keyword is searched in the username, environment, action, values, API key name, tool and origin
	Keyword  string
	SortBy   string
	SortDesc bool
	Offset   int
	// Limit is the size of a page, 0 for no limit
	Limit int
}

type actorKey struct{}

// Actor receives who makes a request, once that is known.
type Actor struct {
	Token *portainer.ScopedTokenData
}

// WithActor returns a context in which SetActor fills in the returned actor.
func WithActor(ctx context.Context) (context.Context, *Actor) {
	actor := &Actor{}

	return context.WithValue(ctx, actorKey{}, actor), actor
}

// SetActor tells who makes the request of ctx. It does nothing when nobody asked.
func SetActor(ctx context.Context, token *portainer.ScopedTokenData) {
	if actor, ok := ctx.Value(actorKey{}).(*Actor); ok {
		actor.Token = token
	}
}

// RecordActivity stores an activity. The ID and the time are set here. A failure is
// logged and not returned: the request is already done.
type automationKey struct{}

type automation struct {
	service *Service
	channel Channel
}

// WithAutomation lets RecordAutomation record what is done with the returned context,
// after the request that started it has ended or without any request.
func WithAutomation(ctx context.Context, service *Service, channel Channel) context.Context {
	return context.WithValue(ctx, automationKey{}, automation{service: service, channel: channel})
}

// RecordAutomation records an activity if ctx comes from WithAutomation.
func RecordAutomation(ctx context.Context, entry ActivityLog) {
	if a, ok := ctx.Value(automationKey{}).(automation); ok {
		entry.Channel = a.channel
		a.service.RecordActivity(entry)
	}
}

func (s *Service) RecordActivity(entry ActivityLog) {
	if s == nil {
		return
	}

	entry.Timestamp = s.now().Unix()
	entry.Username = truncate(entry.Username, maxFieldLength)
	entry.Context = truncate(entry.Context, maxFieldLength)
	entry.APIKeyName = truncate(entry.APIKeyName, maxFieldLength)
	entry.Origin = truncate(entry.Origin, maxFieldLength)
	entry.Action = truncate(entry.Action, maxActionLength)
	entry.Values = truncate(entry.Values, maxValuesLength)

	if err := s.connection.CreateObject(activityLogsBucket, func(id uint64) (int, any) {
		entry.ID = int(id)
		return entry.ID, &entry
	}); err != nil {
		log.Error().Err(err).Msg("failed to record an activity")
	}
}

// ActivityLogs returns the page of logs that query selects, and how many match in total.
func (s *Service) ActivityLogs(query ActivityLogQuery) ([]ActivityLog, int, error) {
	return find(s, activityLogsBucket, query.matches, query.compare, query.Offset, query.Limit)
}

func (q *ActivityLogQuery) matches(entry *ActivityLog) bool {
	if q.After != 0 && entry.Timestamp < q.After || q.Before != 0 && entry.Timestamp > q.Before {
		return false
	}

	if q.Keyword == "" {
		return true
	}

	keyword := strings.ToLower(q.Keyword)
	for _, field := range []string{entry.Username, entry.Context, entry.Action, entry.Values, entry.APIKeyName, entry.Tool, entry.Origin} {
		if strings.Contains(strings.ToLower(field), keyword) {
			return true
		}
	}

	return false
}

func (q *ActivityLogQuery) compare(a, b ActivityLog) int {
	order := 0

	switch strings.ToLower(q.SortBy) {
	case "username":
		order = strings.Compare(strings.ToLower(a.Username), strings.ToLower(b.Username))
	case "context":
		order = strings.Compare(strings.ToLower(a.Context), strings.ToLower(b.Context))
	case "action":
		order = strings.Compare(a.Action, b.Action)
	case "status":
		order = cmp.Compare(a.Status, b.Status)
	case "source":
		order = cmp.Or(strings.Compare(string(a.Channel), string(b.Channel)), strings.Compare(a.APIKeyName, b.APIKeyName), strings.Compare(a.Tool, b.Tool))
	case "origin":
		order = strings.Compare(a.Origin, b.Origin)
	}

	// IDs are given out in the order of the events
	order = cmp.Or(order, cmp.Compare(a.ID, b.ID))
	if q.SortDesc {
		return -order
	}

	return order
}
