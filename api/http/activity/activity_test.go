package activity

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/inprocess"

	"github.com/stretchr/testify/require"
)

// newRecorded returns a handler that authenticates token, answers with status and is
// recorded, and a function that returns what was recorded.
func newRecorded(t *testing.T, token *portainer.ScopedTokenData, next http.HandlerFunc) (http.Handler, func() []audit.ActivityLog) {
	t.Helper()

	_, store := datastore.MustNewTestStore(t, true, false)
	require.NoError(t, store.Endpoint().Create(&portainer.Endpoint{ID: 3, Name: "production"}))

	service, err := audit.Open(t.TempDir(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.Close()) })

	h := Record(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != nil {
			audit.SetActor(r.Context(), token)
		}

		next(w, r)
	}), service, store, nil)

	return h, func() []audit.ActivityLog {
		logs, _, err := service.ActivityLogs(audit.ActivityLogQuery{})
		require.NoError(t, err)

		for i := range logs {
			logs[i].ID, logs[i].Timestamp = 0, 0
		}

		return logs
	}
}

func answer(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
}

func user() *portainer.ScopedTokenData {
	return &portainer.ScopedTokenData{
		TokenData: &portainer.TokenData{ID: 2, Username: "bob"},
		Scope:     portainer.DefaultTokenScope,
	}
}

func TestRecord_WhatIsRecorded(t *testing.T) {
	t.Parallel()

	h, logs := newRecorded(t, user(), answer(http.StatusOK))

	f := func(method, url string, expected string, environment string) {
		t.Helper()

		before := len(logs())
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, url, strings.NewReader(`{"password":"secret"}`)))
		after := logs()

		if expected == "" {
			require.Len(t, after, before)

			return
		}

		require.Len(t, after, before+1)
		require.Equal(t, audit.ActivityLog{
			UserID: 2, Username: "bob", Channel: audit.ChannelUI, Status: 200, Origin: "192.0.2.1",
			Action: expected, Context: environment,
		}, after[before])
	}

	f(http.MethodPost, "/api/endpoints/3/docker/v1.41/containers/web/stop?t=1", "POST /endpoints/3/docker/v1.41/containers/web/stop", "production")
	f(http.MethodDelete, "/api/stacks/1?endpointId=3", "DELETE /stacks/1", "production")
	f(http.MethodPut, "/api/settings", "PUT /settings", "")
	f(http.MethodPost, "/api/docker/99/x", "POST /docker/99/x", "")

	// Reads that hand something out
	f(http.MethodGet, "/api/websocket/exec?endpointId=3&token=secret", "GET /websocket/exec", "production")
	f(http.MethodGet, "/api/kubernetes/config", "GET /kubernetes/config", "")
	f(http.MethodGet, "/api/endpoints/3/docker/containers/web/archive?path=/etc", "GET /endpoints/3/docker/containers/web/archive", "production")
	f(http.MethodGet, "/api/endpoints/3/docker/images/a/b:1/get", "GET /endpoints/3/docker/images/a/b:1/get", "production")

	// The secret of a webhook
	f(http.MethodPost, "/api/stacks/webhooks/very-secret", "POST /stacks/webhooks/{token}", "")
	f(http.MethodPost, "/api/webhooks/very-secret", "POST /webhooks/{token}", "")
	f(http.MethodDelete, "/api/webhooks/7", "DELETE /webhooks/7", "")

	f(http.MethodGet, "/api/stacks", "", "")
	f(http.MethodGet, "/api/endpoints/3/docker/containers/json", "", "")
	f(http.MethodPost, "/api/mcp", "", "")
	f(http.MethodPost, "/api/endpoints/3/kubernetes/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "", "")
	f(http.MethodPost, "/not-the-api", "", "")
}

func TestRecord_Channel(t *testing.T) {
	t.Parallel()

	apiKey := user()
	apiKey.APIKeyID, apiKey.APIKeyName = 5, "ci"

	h, logs := newRecorded(t, apiKey, answer(http.StatusForbidden))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/api/stacks/1", nil))

	require.Equal(t, []audit.ActivityLog{{
		UserID: 2, Username: "bob", Channel: audit.ChannelAPI, APIKeyID: 5, APIKeyName: "ci",
		Status: 403, Origin: "192.0.2.1", Action: "DELETE /stacks/1",
	}}, logs())

	kubeconfig := user()
	kubeconfig.Scope = portainer.KubeconfigTokenScope
	require.Equal(t, audit.ChannelKubeconfig, channelOf(kubeconfig, false))
}

func TestRecord_MCPIncludesReads(t *testing.T) {
	t.Parallel()

	h, logs := newRecorded(t, user(), answer(http.StatusOK))

	dispatcher := inprocess.NewDispatcher()
	dispatcher.Bind(h)

	_, err := dispatcher.Do(t.Context(), &inprocess.Request{
		Path:       "/stacks",
		Credential: inprocess.BearerCredential("token"),
		RemoteAddr: "192.0.2.1:1234",
		Tool:       "StackList",
	})
	require.NoError(t, err)

	recorded := logs()
	require.Len(t, recorded, 1)
	require.Equal(t, audit.ChannelMCP, recorded[0].Channel)
	require.Equal(t, "GET /stacks", recorded[0].Action)
	require.Equal(t, "StackList", recorded[0].Tool)
}

func TestRecord_WithoutUser(t *testing.T) {
	t.Parallel()

	h, logs := newRecorded(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/known") {
			w.WriteHeader(http.StatusNoContent)

			return
		}

		w.WriteHeader(http.StatusNotFound)
	})

	for _, url := range []string{"/api/stacks/webhooks/known", "/api/stacks/webhooks/guess", "/api/auth", "/api/endpoints/3/edge/status/known"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, url, nil))
	}

	require.Equal(t, []audit.ActivityLog{{
		Channel: audit.ChannelWebhook, Status: 204, Origin: "192.0.2.1", Action: "POST /stacks/webhooks/{token}",
	}}, logs())
}

func TestRecord_InterruptedResponse(t *testing.T) {
	t.Parallel()

	h, logs := newRecorded(t, user(), func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		panic(http.ErrAbortHandler)
	})

	require.Panics(t, func() {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/stacks", nil))
	})
	require.Len(t, logs(), 1)
	require.Equal(t, 502, logs()[0].Status)
}

func TestRecord_StreamsAndConsoles(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	h, logs := newRecorded(t, user(), func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = io.WriteString(w, "first")
			w.(http.Flusher).Flush()
			<-release

			return
		}

		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
			<-release
			_ = conn.Close()
		}
	})

	server := httptest.NewServer(h)
	defer server.Close()
	defer close(release)

	// The first part arrives while the handler still runs
	resp, err := http.Post(server.URL+"/api/stacks", "", nil)
	require.NoError(t, err)

	defer func() { _ = resp.Body.Close() }()

	part := make([]byte, 5)
	_, err = io.ReadFull(resp.Body, part)
	require.NoError(t, err)
	require.Equal(t, "first", string(part))
	require.Empty(t, logs())

	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	_, err = io.WriteString(conn, "GET /api/websocket/exec HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
	require.NoError(t, err)

	status, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, status, "101")

	// Recorded while the console is still open
	require.Len(t, logs(), 1)
	require.Equal(t, 101, logs()[0].Status)
}

func TestRecord_WithoutService(t *testing.T) {
	t.Parallel()

	w := httptest.NewRecorder()
	Record(answer(http.StatusTeapot), nil, nil, nil).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/stacks", nil))
	require.Equal(t, http.StatusTeapot, w.Code)
}

func TestRecord_EventsAndWarnings(t *testing.T) {
	t.Parallel()

	h, logs := newRecorded(t, user(), func(w http.ResponseWriter, r *http.Request) {
		audit.RecordEvent(r.Context(), audit.ActivityLog{Action: "Image policy warning: nginx", Context: "production", Status: http.StatusOK})
		audit.Warn(r.Context(), "nginx is 100% not allowed")
		audit.Warn(r.Context(), "nginx is 100% not allowed")

		_, _ = w.Write([]byte("{}"))

		audit.Warn(r.Context(), "too late")
	})

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/stacks", nil))

	require.Equal(t, "nginx%20is%20100%25%20not%20allowed", w.Header().Get(WarningHeader))

	recorded := logs()
	require.Len(t, recorded, 2)
	require.Equal(t, audit.ActivityLog{
		UserID: 2, Username: "bob", Channel: audit.ChannelUI, Status: 200, Origin: "192.0.2.1",
		Action: "Image policy warning: nginx", Context: "production",
	}, recorded[0])

	// Outside of a request
	audit.RecordEvent(t.Context(), audit.ActivityLog{Action: "nothing"})
	audit.Warn(t.Context(), "nothing")
	require.Len(t, logs(), 2)
}
