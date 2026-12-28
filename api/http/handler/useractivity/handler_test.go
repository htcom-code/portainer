package useractivity

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/internal/testhelpers"

	"github.com/stretchr/testify/require"
)

func newTestHandler(t *testing.T) *Handler {
	t.Helper()

	service, err := audit.Open(t.TempDir(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.Close()) })

	service.RecordAuth(audit.AuthLog{Type: audit.AuthSuccess, Context: portainer.AuthenticationInternal, Username: "admin", Origin: "192.0.2.1"})
	service.RecordAuth(audit.AuthLog{Type: audit.AuthFailure, Context: portainer.AuthenticationOAuth, Username: "=cmd()", Origin: "192.0.2.2"})

	service.RecordActivity(audit.ActivityLog{Username: "admin", Context: "=env", Action: "POST /stacks/1/stop", Values: `{"Prune":true}`, Status: 200, Channel: audit.ChannelAPI, APIKeyName: "ci", Tool: "StackStop", Origin: "192.0.2.1"})

	return NewHandler(testhelpers.NewTestRequestBouncer(), service)
}

func get(h http.Handler, url string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, url, nil))

	return w
}

func TestAuthLogs(t *testing.T) {
	t.Parallel()

	h := newTestHandler(t)

	w := get(h, "/useractivity/authlogs?limit=1&sortBy=Timestamp&sortDesc=true&types=1&types=2&contexts=1,3")
	require.Equal(t, http.StatusOK, w.Code)

	var result authLogsResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Equal(t, 2, result.TotalCount)
	require.Len(t, result.Logs, 1)
	require.Equal(t, "=cmd()", result.Logs[0].Username)

	for _, query := range []string{"limit=x", "after=x", "types=x", "contexts=x"} {
		require.Equal(t, http.StatusBadRequest, get(h, "/useractivity/authlogs?"+query).Code, query)
	}
}

func TestAuthLogsCSV(t *testing.T) {
	t.Parallel()

	w := get(newTestHandler(t), "/useractivity/authlogs.csv")
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Header().Get("Content-Disposition"), ".csv")

	rows, err := csv.NewReader(w.Body).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 3)
	require.Equal(t, []string{"192.0.2.1", "Internal", "admin", "Authentication success"}, rows[1][1:])
	// Not a formula
	require.Equal(t, []string{"192.0.2.2", "OAuth", "'=cmd()", "Authentication failure"}, rows[2][1:])
}

func TestAuthLogs_Unavailable(t *testing.T) {
	t.Parallel()

	h := NewHandler(testhelpers.NewTestRequestBouncer(), nil)
	require.Equal(t, http.StatusInternalServerError, get(h, "/useractivity/authlogs").Code)
}

func TestActivityLogs(t *testing.T) {
	t.Parallel()

	h := newTestHandler(t)

	w := get(h, "/useractivity/logs?limit=10&keyword=stacks")
	require.Equal(t, http.StatusOK, w.Code)

	var result activityLogsResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Equal(t, 1, result.TotalCount)
	require.Equal(t, "POST /stacks/1/stop", result.Logs[0].Action)

	require.Equal(t, http.StatusBadRequest, get(h, "/useractivity/logs?limit=x").Code)

	w = get(h, "/useractivity/logs.csv")
	require.Equal(t, http.StatusOK, w.Code)

	rows, err := csv.NewReader(w.Body).ReadAll()
	require.NoError(t, err)
	require.Equal(t, []string{"admin", "'=env", "POST /stacks/1/stop", `{"Prune":true}`, "200", "api", "ci", "StackStop", "192.0.2.1"}, rows[1][1:])
}
