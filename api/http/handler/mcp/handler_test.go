package mcp_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/adminmonitor"
	"github.com/portainer/portainer/api/apikey"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/http/csrf"
	"github.com/portainer/portainer/api/http/handler"
	"github.com/portainer/portainer/api/http/handler/endpoints"
	"github.com/portainer/portainer/api/http/handler/mcp"
	"github.com/portainer/portainer/api/http/handler/settings"
	"github.com/portainer/portainer/api/http/handler/system"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/http/middlewares"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/testhelpers"
	"github.com/portainer/portainer/api/jwt"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	legacyVersion = "2025-11-25"
	modernVersion = "2026-07-28"
	instanceID    = "test-instance-id"
	trustedOrigin = "https://trusted.example"
)

// testServer is the MCP endpoint mounted in the same middleware chain as
// Server.Start builds, on top of a real datastore, bouncer and API key
// service.
type testServer struct {
	chain       http.Handler
	store       dataservices.DataStore
	gate        *offlinegate.OfflineGate
	adminKey    string
	standardKey string
	adminJWT    string
	// readOnlyKey and expiredKey are API keys of the administrator.
	readOnlyKey string
	expiredKey  string
}

type serverOptions struct {
	dispatcher *inprocess.Dispatcher
	tools      []mcp.Tool
	// settings replaces the MCP settings the tests run with by default:
	// writes allowed and no guidance gate, so that a test sees its own tool
	// call and not the guide.
	settings *portainer.MCPSettings
}

func newTestServer(t *testing.T, enabled bool, opts serverOptions) *testServer {
	t.Helper()

	_, store := datastore.MustNewTestStore(t, true, true)

	admin := &portainer.User{ID: 1, Username: "admin", Role: portainer.AdministratorRole}
	require.NoError(t, store.User().Create(admin))

	standard := &portainer.User{ID: 2, Username: "standard", Role: portainer.StandardUserRole}
	require.NoError(t, store.User().Create(standard))

	require.NoError(t, store.UpdateTx(func(tx dataservices.DataStoreTx) error {
		cfg, err := tx.Settings().Settings()
		if err != nil {
			return err
		}

		require.False(t, cfg.EnableMCPServer, "the endpoint must be disabled by default")
		require.Equal(t, portainer.MCPSettings{}, cfg.MCPSettings, "every MCP setting must default to its zero value")

		cfg.EnableMCPServer = enabled
		cfg.MCPSettings = portainer.MCPSettings{AllowWrites: true, DisableGuidance: true}

		if opts.settings != nil {
			cfg.MCPSettings = *opts.settings
		}

		return tx.Settings().UpdateSettings(cfg)
	}))

	jwtService, err := jwt.NewService("1h", store)
	require.NoError(t, err)

	apiKeyService := apikey.NewAPIKeyService(store.APIKeyRepository(), store.User())
	bouncer := security.NewRequestBouncer(t.Context(), store, jwtService, apiKeyService)

	adminKey, _, err := apiKeyService.GenerateApiKey(*admin, "admin key")
	require.NoError(t, err)

	standardKey, _, err := apiKeyService.GenerateApiKey(*standard, "standard key")
	require.NoError(t, err)

	readOnlyKey, _, err := apiKeyService.GenerateApiKey(*admin, "read-only key", apikey.Options{ReadOnly: true})
	require.NoError(t, err)

	expiredKey, _, err := apiKeyService.GenerateApiKey(*admin, "expired key", apikey.Options{ExpiresAt: time.Now().Unix() - 1})
	require.NoError(t, err)

	adminJWT, _, err := jwtService.GenerateToken(&portainer.TokenData{ID: admin.ID, Username: admin.Username, Role: admin.Role})
	require.NoError(t, err)

	dispatcher := opts.dispatcher
	if dispatcher == nil {
		dispatcher = inprocess.NewDispatcher()
	}

	settingsHandler := settings.NewHandler(bouncer)
	settingsHandler.DataStore = store

	settingsHandler.FileService, err = filesystem.NewService(t.TempDir(), "")
	require.NoError(t, err)

	status := &portainer.Status{Version: portainer.APIVersion, InstanceID: instanceID}

	mcpHandler := mcp.NewHandler(bouncer, store, dispatcher, []string{trustedOrigin}, mcp.WithTools(opts.tools...))

	endpointHandler := endpoints.NewHandler(bouncer)
	endpointHandler.DataStore = store

	api := &handler.Handler{
		EndpointHandler: endpointHandler,
		MCPHandler:      mcpHandler,
		SettingsHandler: settingsHandler,
		SystemHandler:   system.NewHandler(bouncer, status, store, nil, nil),
	}

	// The same chain, in the same order, as Server.Start.
	gate := offlinegate.NewOfflineGate()
	monitor := adminmonitor.New(time.Hour, store)

	chain := monitor.WithRedirect(gate.WaitingMiddleware(2*time.Second, api))
	chain = middlewares.WithPanicLogger(middlewares.WithSlowRequestsLogger(chain))

	chain, err = csrf.WithProtect(chain, []string{trustedOrigin})
	require.NoError(t, err)

	dispatcher.Bind(chain)

	return &testServer{
		chain:       chain,
		store:       store,
		gate:        gate,
		adminKey:    adminKey,
		standardKey: standardKey,
		adminJWT:    adminJWT,
		readOnlyKey: readOnlyKey,
		expiredKey:  expiredKey,
	}
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type listedTool struct {
	Name        string          `json:"name"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations struct {
		ReadOnlyHint bool `json:"readOnlyHint"`
	} `json:"annotations"`
}

type toolsListResult struct {
	Tools []listedTool `json:"tools"`
}

func (l toolsListResult) names() []string {
	names := make([]string, 0, len(l.Tools))
	for _, tool := range l.Tools {
		names = append(names, tool.Name)
	}

	return names
}

type toolCallResult struct {
	IsError bool `json:"isError"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

// mcpRequest builds a POST in one of the two request shapes the endpoint has
// to serve. The legacy shape is what clients up to 2025-11-25 send after
// initialize. The modern shape (2026-07-28) has no handshake: every request
// names the protocol version and the client in _meta and repeats the method,
// and for tools/call the tool name, in headers.
func mcpRequest(t *testing.T, version, method string, params map[string]any) *http.Request {
	t.Helper()

	headers := map[string]string{
		"Content-Type":         "application/json",
		"Accept":               "application/json, text/event-stream",
		"MCP-Protocol-Version": version,
	}

	if version == modernVersion {
		if params == nil {
			params = map[string]any{}
		}

		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion":    modernVersion,
			"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "test", "version": "1"},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		}

		headers["Mcp-Method"] = method
		if name, ok := params["name"].(string); ok {
			headers["Mcp-Name"] = name
		}
	}

	message := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		message["params"] = params
	}

	body, err := json.Marshal(message)
	require.NoError(t, err)

	r := httptest.NewRequest(http.MethodPost, "/api/mcp", bytes.NewReader(body))
	r.Host = "portainer.example"
	r.RemoteAddr = "192.0.2.10:4242"

	for name, value := range headers {
		r.Header.Set(name, value)
	}

	return r
}

func (s *testServer) settings(t *testing.T) *portainer.Settings {
	t.Helper()

	var cfg *portainer.Settings

	require.NoError(t, s.store.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		cfg, err = tx.Settings().Settings()

		return err
	}))

	return cfg
}

func (s *testServer) do(r *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	s.chain.ServeHTTP(rr, r)

	return rr
}

func (s *testServer) rpc(t *testing.T, apiKey, version, method string, params map[string]any) json.RawMessage {
	t.Helper()

	r := mcpRequest(t, version, method, params)
	r.Header.Set(portainer.APIKeyHeader, apiKey)

	rr := s.do(r)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.Equal(t, "application/json", rr.Header().Get("Content-Type"))

	var resp rpcResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp), rr.Body.String())
	require.Nil(t, resp.Error, rr.Body.String())

	return resp.Result
}

func (s *testServer) callTool(t *testing.T, apiKey, version, name string, arguments map[string]any) toolCallResult {
	t.Helper()

	params := map[string]any{"name": name}
	if arguments != nil {
		params["arguments"] = arguments
	}

	var result toolCallResult
	require.NoError(t, json.Unmarshal(s.rpc(t, apiKey, version, "tools/call", params), &result))
	require.NotEmpty(t, result.Content)
	require.Equal(t, "text", result.Content[0].Type)

	return result
}

func TestMCP_disabledByDefault(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, false, serverOptions{})

	tests := []struct {
		name   string
		apiKey string
	}{
		{name: "without credentials"},
		{name: "with a valid API key", apiKey: s.adminKey},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, method := range []string{http.MethodPost, http.MethodGet} {
				r := mcpRequest(t, legacyVersion, "tools/list", nil)
				r.Method = method

				if tt.apiKey != "" {
					r.Header.Set(portainer.APIKeyHeader, tt.apiKey)
				}

				assert.Equal(t, http.StatusNotFound, s.do(r).Code, method)
			}
		})
	}
}

// The setting is read on every request: no restart is needed to switch it.
func TestMCP_settingTakesEffectImmediately(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, false, serverOptions{})

	request := func() int {
		r := mcpRequest(t, legacyVersion, "tools/list", nil)
		r.Header.Set(portainer.APIKeyHeader, s.adminKey)

		return s.do(r).Code
	}

	setEnabled := func(enabled bool) {
		body := fmt.Sprintf(`{"EnableMCPServer":%t}`, enabled)

		r := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
		r.Header.Set(portainer.APIKeyHeader, s.adminKey)

		rr := s.do(r)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var got portainer.Settings
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
		require.Equal(t, enabled, got.EnableMCPServer)
	}

	require.Equal(t, http.StatusNotFound, request())

	setEnabled(true)
	require.Equal(t, http.StatusOK, request())

	// An update that does not mention the setting leaves it alone.
	r := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"EnforceEdgeID":false}`))
	r.Header.Set(portainer.APIKeyHeader, s.adminKey)
	require.Equal(t, http.StatusOK, s.do(r).Code)
	require.Equal(t, http.StatusOK, request())

	setEnabled(false)
	require.Equal(t, http.StatusNotFound, request())
}

func TestMCP_authentication(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true, serverOptions{})

	tests := []struct {
		name       string
		prepare    func(r *http.Request)
		wantStatus int
	}{
		{name: "no credentials", prepare: func(*http.Request) {}, wantStatus: http.StatusUnauthorized},
		{
			name:       "valid API key",
			prepare:    func(r *http.Request) { r.Header.Set(portainer.APIKeyHeader, s.adminKey) },
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid API key of a standard user",
			prepare:    func(r *http.Request) { r.Header.Set(portainer.APIKeyHeader, s.standardKey) },
			wantStatus: http.StatusOK,
		},
		{
			name:       "unknown API key",
			prepare:    func(r *http.Request) { r.Header.Set(portainer.APIKeyHeader, "ptr_unknown") },
			wantStatus: http.StatusUnauthorized,
		},
		{
			// Stopped by the CSRF middleware before it reaches the endpoint.
			name:       "session cookie without Origin",
			prepare:    func(r *http.Request) { testhelpers.AddTestSecurityCookie(r, s.adminJWT) },
			wantStatus: http.StatusForbidden,
		},
		{
			// A request the browser UI could send, and one that every other
			// API route accepts.
			name: "session cookie from the same origin",
			prepare: func(r *http.Request) {
				testhelpers.AddTestSecurityCookie(r, s.adminJWT)
				r.Header.Set("Origin", "http://portainer.example")
				r.Header.Set("Sec-Fetch-Site", "same-origin")
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			// Bearer tokens are not accepted until the endpoint has its own.
			name:       "valid session JWT as bearer token",
			prepare:    func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+s.adminJWT) },
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "API key and Authorization together",
			prepare: func(r *http.Request) {
				r.Header.Set(portainer.APIKeyHeader, s.adminKey)
				r.Header.Set("Authorization", "Bearer "+s.adminJWT)
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			// The API key decides; the cookie is ignored.
			name: "unknown API key with a valid session cookie",
			prepare: func(r *http.Request) {
				r.Header.Set(portainer.APIKeyHeader, "ptr_unknown")
				testhelpers.AddTestSecurityCookie(r, s.adminJWT)
			},
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, version := range []string{legacyVersion, modernVersion} {
				r := mcpRequest(t, version, "tools/list", nil)
				tt.prepare(r)

				rr := s.do(r)
				assert.Equal(t, tt.wantStatus, rr.Code, "%s: %s", version, rr.Body.String())
			}
		})
	}
}

func TestMCP_originValidation(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true, serverOptions{})

	tests := []struct {
		name       string
		method     string
		origin     string
		fetchSite  string
		wantStatus int
	}{
		{name: "no Origin", method: http.MethodPost, wantStatus: http.StatusOK},
		{name: "same origin", method: http.MethodPost, origin: "http://portainer.example", fetchSite: "same-origin", wantStatus: http.StatusOK},
		{name: "trusted origin", method: http.MethodPost, origin: trustedOrigin, fetchSite: "cross-site", wantStatus: http.StatusOK},
		{name: "foreign origin", method: http.MethodPost, origin: "https://evil.example", wantStatus: http.StatusForbidden},
		{name: "foreign origin claiming to be same-origin", method: http.MethodPost, origin: "https://evil.example", fetchSite: "same-origin", wantStatus: http.StatusForbidden},
		{name: "opaque origin", method: http.MethodPost, origin: "null", wantStatus: http.StatusForbidden},
		// The CSRF middleware lets safe methods through; the endpoint does not.
		{name: "foreign origin on GET", method: http.MethodGet, origin: "https://evil.example", wantStatus: http.StatusForbidden},
		{name: "no Origin on GET", method: http.MethodGet, wantStatus: http.StatusMethodNotAllowed},
		{name: "no Origin on DELETE", method: http.MethodDelete, wantStatus: http.StatusMethodNotAllowed},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := mcpRequest(t, legacyVersion, "tools/list", nil)
			r.Method = tt.method
			r.Header.Set(portainer.APIKeyHeader, s.adminKey)

			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}

			if tt.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tt.fetchSite)
			}

			rr := s.do(r)
			assert.Equal(t, tt.wantStatus, rr.Code, rr.Body.String())
		})
	}
}

func TestMCP_systemStatusTool(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true, serverOptions{})

	for _, version := range []string{legacyVersion, modernVersion} {
		t.Run(version, func(t *testing.T) {
			if version == legacyVersion {
				var initialized struct {
					ProtocolVersion string         `json:"protocolVersion"`
					Capabilities    map[string]any `json:"capabilities"`
					ServerInfo      struct {
						Name    string `json:"name"`
						Version string `json:"version"`
					} `json:"serverInfo"`
				}

				require.NoError(t, json.Unmarshal(s.rpc(t, s.adminKey, version, "initialize", map[string]any{
					"protocolVersion": legacyVersion,
					"capabilities":    map[string]any{},
					"clientInfo":      map[string]any{"name": "test", "version": "1"},
				}), &initialized))

				assert.Equal(t, legacyVersion, initialized.ProtocolVersion)
				assert.Equal(t, "portainer", initialized.ServerInfo.Name)
				assert.Equal(t, portainer.APIVersion, initialized.ServerInfo.Version)
				assert.Equal(t, map[string]any{"tools": map[string]any{}}, initialized.Capabilities)
			} else {
				var discovered struct {
					SupportedVersions []string       `json:"supportedVersions"`
					Capabilities      map[string]any `json:"capabilities"`
				}

				require.NoError(t, json.Unmarshal(s.rpc(t, s.adminKey, version, "server/discover", nil), &discovered))
				assert.Contains(t, discovered.SupportedVersions, modernVersion)
				assert.Contains(t, discovered.SupportedVersions, legacyVersion)
				assert.Equal(t, map[string]any{"tools": map[string]any{}}, discovered.Capabilities)
			}

			var list toolsListResult
			require.NoError(t, json.Unmarshal(s.rpc(t, s.adminKey, version, "tools/list", nil), &list))
			require.Greater(t, len(list.Tools), 100)

			index := slices.IndexFunc(list.Tools, func(tool listedTool) bool { return tool.Name == "systemStatus" })
			require.GreaterOrEqual(t, index, 0)
			assert.True(t, list.Tools[index].Annotations.ReadOnlyHint)

			for _, key := range []string{s.adminKey, s.standardKey} {
				result := s.callTool(t, key, version, "systemStatus", nil)
				require.False(t, result.IsError, result.Content[0].Text)

				var status portainer.Status
				require.NoError(t, json.Unmarshal([]byte(result.Content[0].Text), &status))
				assert.Equal(t, portainer.APIVersion, status.Version)
				assert.Equal(t, instanceID, status.InstanceID)
			}
		})
	}
}

func TestMCP_unknownTool(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true, serverOptions{})

	for _, version := range []string{legacyVersion, modernVersion} {
		r := mcpRequest(t, version, "tools/call", map[string]any{"name": "doesNotExist"})
		r.Header.Set(portainer.APIKeyHeader, s.adminKey)

		rr := s.do(r)

		var resp rpcResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp), rr.Body.String())
		require.NotNil(t, resp.Error, version)
		assert.Equal(t, -32602, resp.Error.Code, version)
	}
}

// Tools run API operations as the caller: what the bouncer refuses over REST
// it refuses through a tool.
func TestMCP_toolRunsWithCallerPermissions(t *testing.T) {
	t.Parallel()

	settingsTool := mcp.Tool{
		Name:     "settingsInspect",
		ReadOnly: true,
		Request: func(map[string]json.RawMessage) (*inprocess.Request, error) {
			return &inprocess.Request{Method: http.MethodGet, Path: "/settings"}, nil
		},
	}

	s := newTestServer(t, true, serverOptions{tools: []mcp.Tool{settingsTool}})

	for _, version := range []string{legacyVersion, modernVersion} {
		t.Run(version, func(t *testing.T) {
			result := s.callTool(t, s.adminKey, version, "settingsInspect", nil)
			require.False(t, result.IsError, result.Content[0].Text)

			var got portainer.Settings
			require.NoError(t, json.Unmarshal([]byte(result.Content[0].Text), &got))
			assert.True(t, got.EnableMCPServer)

			result = s.callTool(t, s.standardKey, version, "settingsInspect", nil)
			require.True(t, result.IsError)
			assert.Contains(t, result.Content[0].Text, "HTTP error 403")
		})
	}
}

func TestMCP_toolCallForwardsTheCaller(t *testing.T) {
	t.Parallel()

	type seen struct {
		Arguments string
		Request   *inprocess.Request
	}

	calls := make(chan seen, 1)

	// The request is observed after the handler filled in the caller. The
	// operation itself is irrelevant here.
	var observed *inprocess.Request

	tool := mcp.Tool{
		Name:        "echo",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"integer"}},"required":["id"]}`),
		Request: func(arguments map[string]json.RawMessage) (*inprocess.Request, error) {
			if _, ok := arguments["id"]; !ok {
				return nil, errors.New("id is required")
			}

			observed = &inprocess.Request{Method: http.MethodGet, Path: "/system/status"}
			calls <- seen{Arguments: string(arguments["id"]), Request: observed}

			return observed, nil
		},
	}

	s := newTestServer(t, true, serverOptions{tools: []mcp.Tool{tool}})

	for _, version := range []string{legacyVersion, modernVersion} {
		t.Run(version, func(t *testing.T) {
			result := s.callTool(t, s.standardKey, version, "echo", map[string]any{"id": 7})
			require.False(t, result.IsError, result.Content[0].Text)

			call := <-calls
			assert.Equal(t, "7", call.Arguments)
			assert.Equal(t, inprocess.APIKeyCredential(s.standardKey), call.Request.Credential)
			assert.Equal(t, "192.0.2.10:4242", call.Request.RemoteAddr)
			assert.Equal(t, "portainer.example", call.Request.Host)

			result = s.callTool(t, s.standardKey, version, "echo", map[string]any{})
			require.True(t, result.IsError)
			assert.Contains(t, result.Content[0].Text, "Invalid arguments: id is required")
		})
	}
}

func TestMCP_toolCallFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		dispatcher *inprocess.Dispatcher
		path       string
		wantText   string
	}{
		{
			name:       "response over the size limit",
			dispatcher: inprocess.NewDispatcher(inprocess.WithMaxResponseBytes(8)),
			path:       "/system/status",
			wantText:   "exceeds the size limit",
		},
		{
			name:     "path that escapes the operation",
			path:     "/system/../backup",
			wantText: "invalid path",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tool := mcp.Tool{
				Name: "probe",
				Request: func(map[string]json.RawMessage) (*inprocess.Request, error) {
					return &inprocess.Request{Method: http.MethodGet, Path: tt.path}, nil
				},
			}

			s := newTestServer(t, true, serverOptions{dispatcher: tt.dispatcher, tools: []mcp.Tool{tool}})

			for _, version := range []string{legacyVersion, modernVersion} {
				result := s.callTool(t, s.adminKey, version, "probe", nil)
				require.True(t, result.IsError, version)
				assert.Contains(t, result.Content[0].Text, tt.wantText, version)
			}
		})
	}
}

// A tool that changes state while a backup holds the gate: the MCP request is
// not blocked on entry, the inner call waits like any other mutating request
// and gives up on the gate timeout, and nothing stays locked afterwards.
func TestMCP_offlineGate(t *testing.T) {
	t.Parallel()

	updateTool := mcp.Tool{
		Name: "settingsUpdate",
		Request: func(map[string]json.RawMessage) (*inprocess.Request, error) {
			return &inprocess.Request{Method: http.MethodPut, Path: "/settings", Body: []byte(`{"LogoURL":"https://example.com/logo.png"}`)}, nil
		},
	}

	s := newTestServer(t, true, serverOptions{tools: []mcp.Tool{updateTool}})

	unlock := s.gate.Lock()

	// Listing tools does not change anything and is served during a backup.
	var list toolsListResult
	require.NoError(t, json.Unmarshal(s.rpc(t, s.adminKey, modernVersion, "tools/list", nil), &list))
	require.Contains(t, list.names(), "settingsUpdate")

	result := s.callTool(t, s.adminKey, modernVersion, "systemStatus", nil)
	require.False(t, result.IsError)

	result = s.callTool(t, s.adminKey, modernVersion, "settingsUpdate", nil)
	require.True(t, result.IsError)
	assert.Contains(t, result.Content[0].Text, "HTTP error 408")

	require.Empty(t, s.settings(t).LogoURL, "nothing may be written while the gate is locked")

	unlock()

	result = s.callTool(t, s.adminKey, modernVersion, "settingsUpdate", nil)
	require.False(t, result.IsError, result.Content[0].Text)

	require.Equal(t, "https://example.com/logo.png", s.settings(t).LogoURL)

	// The gate is free again: a backup can take it without waiting.
	locked := make(chan func())
	go func() { locked <- s.gate.Lock() }()

	select {
	case unlock := <-locked:
		unlock()
	case <-time.After(5 * time.Second):
		t.Fatal("the gate is still held after the MCP requests returned")
	}
}
