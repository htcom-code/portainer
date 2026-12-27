package audit

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/filesystem"

	"github.com/stretchr/testify/require"
)

func newService(t *testing.T, path string, key []byte) *Service {
	t.Helper()

	service, err := Open(path, key)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.Close()) })

	return service
}

func ids(logs []AuthLog) []int {
	result := []int{}
	for _, entry := range logs {
		result = append(result, entry.ID)
	}

	return result
}

func TestAuthLogs_Query(t *testing.T) {
	t.Parallel()

	service := newService(t, t.TempDir(), nil)

	start := time.Unix(1_000_000, 0)
	for i, entry := range []AuthLog{
		{Type: AuthSuccess, Context: portainer.AuthenticationInternal, Username: "Bob", Origin: "192.0.2.1"},
		{Type: AuthFailure, Context: portainer.AuthenticationLDAP, Username: "alice", Origin: "192.0.2.2"},
		{Type: AuthSuccess, Context: portainer.AuthenticationOAuth, Username: "carol", Origin: "198.51.100.1"},
		{Type: Logout, Username: "Bob", Origin: "192.0.2.1"},
	} {
		service.now = func() time.Time { return start.Add(time.Duration(i) * time.Minute) }
		service.RecordAuth(entry)
	}

	tests := []struct {
		name     string
		query    AuthLogQuery
		expected []int
		total    int
	}{
		{"all", AuthLogQuery{}, []int{1, 2, 3, 4}, 4},
		{"newest first", AuthLogQuery{SortBy: "Timestamp", SortDesc: true}, []int{4, 3, 2, 1}, 4},
		{"page", AuthLogQuery{Offset: 1, Limit: 2}, []int{2, 3}, 4},
		{"page past the end", AuthLogQuery{Offset: 10, Limit: 2}, []int{}, 4},
		{"negative offset", AuthLogQuery{Offset: -1, Limit: 1}, []int{1}, 4},
		{"keyword in username", AuthLogQuery{Keyword: "bOB"}, []int{1, 4}, 2},
		{"keyword in origin", AuthLogQuery{Keyword: "198.51"}, []int{3}, 1},
		{"type", AuthLogQuery{Types: []AuthEvent{AuthFailure, Logout}}, []int{2, 4}, 2},
		{"context", AuthLogQuery{Contexts: []portainer.AuthenticationMethod{portainer.AuthenticationOAuth}}, []int{3}, 1},
		{"time", AuthLogQuery{After: start.Unix() + 60, Before: start.Unix() + 120}, []int{2, 3}, 2},
		{"sort by username", AuthLogQuery{SortBy: "username"}, []int{2, 1, 4, 3}, 4},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			logs, total, err := service.AuthLogs(test.query)
			require.NoError(t, err)
			require.Equal(t, test.expected, ids(logs))
			require.Equal(t, test.total, total)
		})
	}
}

func TestDeleteOlderThan(t *testing.T) {
	t.Parallel()

	service := newService(t, t.TempDir(), nil)

	now := time.Unix(10_000_000, 0)
	for _, age := range []time.Duration{3 * time.Hour, 2 * time.Hour, time.Hour, 0} {
		service.now = func() time.Time { return now.Add(-age) }
		service.RecordAuth(AuthLog{})
	}

	require.NoError(t, service.DeleteOlderThan(90*time.Minute))

	logs, _, err := service.AuthLogs(AuthLogQuery{})
	require.NoError(t, err)
	require.Equal(t, []int{3, 4}, ids(logs))
}

func TestRecordAuth_TruncatesClientInput(t *testing.T) {
	t.Parallel()

	service := newService(t, t.TempDir(), nil)
	service.RecordAuth(AuthLog{Username: strings.Repeat("é", 1000)})

	logs, _, err := service.AuthLogs(AuthLogQuery{})
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("é", maxFieldLength/2), logs[0].Username)
}

func TestOpen_EncryptsAndKeepsRecords(t *testing.T) {
	t.Parallel()

	path := t.TempDir()
	key := bytes.Repeat([]byte("k"), 32)

	service, err := Open(path, key)
	require.NoError(t, err)
	service.RecordAuth(AuthLog{Username: "readable-name"})
	require.NoError(t, service.Close())

	content, err := os.ReadFile(filesystem.JoinPaths(path, directory, "portainer.edb"))
	require.NoError(t, err)
	require.NotContains(t, string(content), "readable-name")

	logs, _, err := newService(t, path, key).AuthLogs(AuthLogQuery{})
	require.NoError(t, err)
	require.Equal(t, "readable-name", logs[0].Username)
}

func TestNilService(t *testing.T) {
	t.Parallel()

	var service *Service

	service.RecordAuth(AuthLog{})
	require.NoError(t, service.DeleteOlderThan(time.Hour))
	require.NoError(t, service.Close())

	_, _, err := service.AuthLogs(AuthLogQuery{})
	require.ErrorIs(t, err, ErrUnavailable)
}
