package mcp_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	portainer "github.com/portainer/portainer/api"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// apiKeyTransport adds the API key to every request, the way an MCP client is
// configured with a static header.
type apiKeyTransport struct {
	apiKey string
}

func (t apiKeyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if t.apiKey != "" {
		r.Header.Set(portainer.APIKeyHeader, t.apiKey)
	}

	return http.DefaultTransport.RoundTrip(r)
}

// methodRecorder notes the JSON-RPC methods that reach the server, to tell
// which request shape the client really used.
type methodRecorder struct {
	mu      sync.Mutex
	methods []string
}

func (m *methodRecorder) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))

		var message struct {
			Method string `json:"method"`
		}

		if json.Unmarshal(body, &message) == nil && message.Method != "" {
			m.mu.Lock()
			m.methods = append(m.methods, message.Method)
			m.mu.Unlock()
		}

		next.ServeHTTP(w, r)
	})
}

func (m *methodRecorder) seen() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	return append([]string(nil), m.methods...)
}

func connectSDKClient(t *testing.T, url, apiKey, version string) (*mcpsdk.ClientSession, error) {
	t.Helper()

	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "test-client", Version: "1"}, nil)

	return client.Connect(t.Context(), &mcpsdk.StreamableClientTransport{
		Endpoint:             url + "/api/mcp",
		HTTPClient:           &http.Client{Transport: apiKeyTransport{apiKey: apiKey}},
		DisableStandaloneSSE: true,
	}, &mcpsdk.ClientSessionOptions{ProtocolVersion: version})
}

// The go-sdk client is a real MCP client: it negotiates the protocol itself
// instead of replaying requests written for this server. It speaks both
// shapes, selected by the protocol version it is asked to use.
func TestMCP_sdkClient(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true, serverOptions{})

	tests := []struct {
		name          string
		version       string
		wantMethod    string
		wantNotMethod string
	}{
		{name: "legacy handshake", version: legacyVersion, wantMethod: "initialize", wantNotMethod: "server/discover"},
		{name: "modern per-request shape", version: modernVersion, wantMethod: "server/discover", wantNotMethod: "initialize"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := &methodRecorder{}
			server := httptest.NewServer(recorder.wrap(s.chain))
			t.Cleanup(server.Close)

			session, err := connectSDKClient(t, server.URL, s.standardKey, tt.version)
			require.NoError(t, err)

			t.Cleanup(func() { _ = session.Close() })

			list, err := session.ListTools(t.Context(), nil)
			require.NoError(t, err)
			require.True(t, slices.ContainsFunc(list.Tools, func(tool *mcpsdk.Tool) bool { return tool.Name == "systemStatus" }))

			result, err := session.CallTool(t.Context(), &mcpsdk.CallToolParams{Name: "systemStatus"})
			require.NoError(t, err)
			require.False(t, result.IsError)
			require.Len(t, result.Content, 1)

			text, ok := result.Content[0].(*mcpsdk.TextContent)
			require.True(t, ok)

			var status portainer.Status
			require.NoError(t, json.Unmarshal([]byte(text.Text), &status))
			assert.Equal(t, portainer.APIVersion, status.Version)
			assert.Equal(t, instanceID, status.InstanceID)

			methods := recorder.seen()
			assert.Contains(t, methods, tt.wantMethod)
			assert.NotContains(t, methods, tt.wantNotMethod)
			assert.Contains(t, methods, "tools/list")
			assert.Contains(t, methods, "tools/call")
		})
	}
}

func TestMCP_sdkClientWithoutKey(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true, serverOptions{})

	server := httptest.NewServer(s.chain)
	t.Cleanup(server.Close)

	for _, version := range []string{legacyVersion, modernVersion} {
		session, err := connectSDKClient(t, server.URL, "", version)
		if err == nil {
			// A client that defers its first request still must not get through.
			_, err = session.ListTools(t.Context(), nil)
			_ = session.Close()
		}

		require.Error(t, err, version)
		assert.Contains(t, err.Error(), "Unauthorized", version)
	}
}
