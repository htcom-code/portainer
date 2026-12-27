package audit

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestActivityLogs(t *testing.T) {
	t.Parallel()

	service := newService(t, t.TempDir(), nil)

	now := time.Unix(1_000_000, 0)
	for i, entry := range []ActivityLog{
		{Username: "bob", Context: "production", Action: "POST /stacks/1/stop", Status: 200, Channel: ChannelUI},
		{Username: "alice", Context: "test", Action: "DELETE /stacks/2", Status: 403, Channel: ChannelAPI, APIKeyName: "CI key"},
		{Action: "POST /stacks/webhooks/{token}", Status: 204, Channel: ChannelWebhook},
	} {
		service.now = func() time.Time { return now.Add(time.Duration(i) * time.Hour) }
		service.RecordActivity(entry)
	}

	f := func(query ActivityLogQuery, expected ...int) {
		t.Helper()

		logs, _, err := service.ActivityLogs(query)
		require.NoError(t, err)

		ids := []int{}
		for _, entry := range logs {
			ids = append(ids, entry.ID)
		}

		require.Equal(t, expected, ids)
	}

	f(ActivityLogQuery{}, 1, 2, 3)
	f(ActivityLogQuery{SortBy: "Timestamp", SortDesc: true, Limit: 2}, 3, 2)
	f(ActivityLogQuery{SortBy: "Status"}, 1, 3, 2)
	f(ActivityLogQuery{SortBy: "Source"}, 2, 1, 3)
	f(ActivityLogQuery{Keyword: "ci KEY"}, 2)
	f(ActivityLogQuery{Keyword: "PRODUCTION"}, 1)
	f(ActivityLogQuery{Keyword: "webhooks"}, 3)
	f(ActivityLogQuery{After: now.Unix() + 1, Before: now.Unix() + 3600}, 2)

	// Both kinds of records expire
	service.RecordAuth(AuthLog{})
	service.now = func() time.Time { return now.Add(3 * time.Hour) }
	require.NoError(t, service.DeleteOlderThan(90*time.Minute))
	f(ActivityLogQuery{}, 3)
}
