package mcp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/handler/mcp"
	"github.com/portainer/portainer/api/http/inprocess"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (s *testServer) listTools(t *testing.T) map[string]bool {
	t.Helper()

	var list toolsListResult
	require.NoError(t, json.Unmarshal(s.rpc(t, s.adminKey, modernVersion, "tools/list", nil), &list))

	readOnly := make(map[string]bool, len(list.Tools))
	for _, tool := range list.Tools {
		readOnly[tool.Name] = tool.Annotations.ReadOnlyHint

		assert.Contains(t, string(tool.InputSchema), `"select"`, "%s has no select argument", tool.Name)
	}

	return readOnly
}

func (s *testServer) putSettings(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()

	r := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
	r.Header.Set(portainer.APIKeyHeader, s.adminKey)

	return s.do(r)
}

// What the most restrictive settings serve: reads only, no
// proxies, the default profiles, the guide first.
func TestMCP_restrictiveSettings(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true, serverOptions{settings: &portainer.MCPSettings{ExtraProtection: true}})

	tools := s.listTools(t)

	for name, readOnly := range tools {
		assert.True(t, readOnly, "%s is served in read-only mode but is not read-only", name)
	}

	for _, name := range []string{"systemStatus", "EndpointList", "StackList", "getAllKubernetesPods", "HelmList", "GitOpsSourcesList", "SettingsInspect", "get_guidance"} {
		assert.Contains(t, tools, name)
	}

	// Writes, the proxies, and what only other profiles carry.
	for _, name := range []string{"StackDelete", "SettingsUpdate", "docker_proxy", "kubernetes_proxy", "UserList", "EdgeGroupList"} {
		assert.NotContains(t, tools, name)
	}

	// A write that is not listed cannot be called by name either.
	r := mcpRequest(t, modernVersion, "tools/call", map[string]any{"name": "StackDelete", "arguments": map[string]any{"id": 1}})
	r.Header.Set(portainer.APIKeyHeader, s.adminKey)

	var resp rpcResponse
	require.NoError(t, json.Unmarshal(s.do(r).Body.Bytes(), &resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, -32602, resp.Error.Code)

	// The first call of a caller gets the guide instead of its result.
	result := s.callTool(t, s.adminKey, modernVersion, "systemStatus", nil)
	require.False(t, result.IsError)
	assert.True(t, strings.HasPrefix(result.Content[0].Text, "This Portainer MCP server delivers its operating guide"))

	result = s.callTool(t, s.adminKey, legacyVersion, "systemStatus", nil)
	assert.Contains(t, result.Content[0].Text, instanceID)

	// Callers are told apart by their own credential.
	result = s.callTool(t, s.standardKey, modernVersion, "systemStatus", nil)
	assert.True(t, strings.HasPrefix(result.Content[0].Text, "This Portainer MCP server delivers its operating guide"))
}

func TestMCP_settingsSelectTheTools(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		settings portainer.MCPSettings
		want     []string
		wantNot  []string
		// readOnlyHint expected for the proxy tools, when they are served.
		proxyReadOnly bool
	}{
		{
			name:     "writes allowed",
			settings: portainer.MCPSettings{AllowWrites: true},
			want:     []string{"StackList", "StackDelete", "SettingsUpdate", "dockerContainerRecreate", "get_guidance"},
			wantNot:  []string{"docker_proxy", "UserList"},
		},
		{
			name:          "proxies in read-only mode",
			settings:      portainer.MCPSettings{EnableProxy: true},
			want:          []string{"docker_proxy", "kubernetes_proxy", "StackList"},
			wantNot:       []string{"StackDelete"},
			proxyReadOnly: true,
		},
		{
			name:     "proxies with writes",
			settings: portainer.MCPSettings{EnableProxy: true, AllowWrites: true},
			want:     []string{"docker_proxy", "kubernetes_proxy", "StackDelete"},
		},
		{
			name:     "one profile",
			settings: portainer.MCPSettings{Profiles: []string{"GITOPS"}, AllowWrites: true},
			want:     []string{"GitOpsSourcesList", "GitOpsSourcesDelete", "get_guidance"},
			wantNot:  []string{"StackList", "systemStatus", "EndpointList"},
		},
		{
			name:     "edge and admin",
			settings: portainer.MCPSettings{Profiles: []string{"EDGE", "ADMIN"}},
			want:     []string{"EdgeGroupList", "EdgeStackList", "UserList", "TeamList", "RegistryList", "EndpointGroupInspect"},
			wantNot:  []string{"StackList", "UserDelete"},
		},
		{
			name:     "everything",
			settings: portainer.MCPSettings{Profiles: []string{"ALL"}, AllowWrites: true, EnableProxy: true},
			want:     []string{"StackList", "UserDelete", "UserUpdate", "WebhookList", "CustomTemplateList", "docker_proxy"},
			// Never tools, whatever the profile.
			wantNot: []string{"Backup", "Restore", "systemUpgrade", "AuthenticateUser", "Logout"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			settings := tt.settings
			settings.DisableGuidance = true
			settings.ExtraProtection = true

			s := newTestServer(t, true, serverOptions{settings: &settings})
			tools := s.listTools(t)

			for _, name := range tt.want {
				assert.Contains(t, tools, name)
			}

			for _, name := range tt.wantNot {
				assert.NotContains(t, tools, name)
			}

			assert.True(t, tools["get_guidance"])
			assert.True(t, tools["systemStatus"] || !containsKey(tools, "systemStatus"))

			if containsKey(tools, "StackDelete") {
				assert.False(t, tools["StackDelete"])
			}

			if settings.EnableProxy {
				assert.Equal(t, tt.proxyReadOnly, tools["docker_proxy"])
				assert.Equal(t, tt.proxyReadOnly, tools["kubernetes_proxy"])
			}
		})
	}
}

func containsKey(m map[string]bool, key string) bool {
	_, ok := m[key]

	return ok
}

// The MCP settings are part of the settings API: read with the settings,
// changed field by field, effective on the next request.
func TestMCP_settingsAPI(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true, serverOptions{settings: &portainer.MCPSettings{DisableGuidance: true}})

	require.NotContains(t, s.listTools(t), "docker_proxy")

	rr := s.putSettings(t, `{"MCPSettings": {"EnableProxy": true, "Profiles": ["DOCKER"]}}`)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	var got portainer.Settings
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
	assert.Equal(t, portainer.MCPSettings{EnableProxy: true, DisableGuidance: true, Profiles: []string{"DOCKER"}}, got.MCPSettings)
	assert.True(t, got.EnableMCPServer, "fields that are not sent keep their value")

	tools := s.listTools(t)
	assert.Contains(t, tools, "docker_proxy")
	assert.Contains(t, tools, "StackList")
	assert.NotContains(t, tools, "systemStatus")
	assert.NotContains(t, tools, "StackDelete")

	// An empty list restores the default profiles; other fields stay.
	rr = s.putSettings(t, `{"MCPSettings": {"Profiles": [], "AllowWrites": true}}`)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	assert.Equal(t, portainer.MCPSettings{EnableProxy: true, DisableGuidance: true, AllowWrites: true, Profiles: []string{}}, s.settings(t).MCPSettings)

	tools = s.listTools(t)
	assert.Contains(t, tools, "systemStatus")
	assert.Contains(t, tools, "StackDelete")

	// An update without MCP settings leaves them alone.
	require.Equal(t, http.StatusOK, s.putSettings(t, `{"EnforceEdgeID": false}`).Code)
	assert.True(t, s.settings(t).MCPSettings.EnableProxy)

	rr = s.putSettings(t, `{"MCPSettings": {"Profiles": ["DOCKER", "docker"]}}`)
	require.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), `nknown MCP profile \"docker\"`)

	// Only an administrator changes them.
	r := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"MCPSettings": {"ExposeSecretValues": true}}`))
	r.Header.Set(portainer.APIKeyHeader, s.standardKey)
	require.Equal(t, http.StatusForbidden, s.do(r).Code)
	assert.False(t, s.settings(t).MCPSettings.ExposeSecretValues)

	// The settings reach the model only through the API it is allowed to
	// call: they are not in the public settings.
	r = httptest.NewRequest(http.MethodGet, "/api/settings/public", nil)
	rr = s.do(r)
	require.Equal(t, http.StatusOK, rr.Code)
	assert.NotContains(t, rr.Body.String(), "MCPSettings")
}

// A generated tool end to end: arguments to request, the bouncer, the
// response shaped for the model.
func TestMCP_generatedToolEndToEnd(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true, serverOptions{settings: &portainer.MCPSettings{DisableGuidance: true, AllowWrites: true}})

	result := s.callTool(t, s.adminKey, modernVersion, "SettingsInspect", map[string]any{"select": "{mcp:EnableMCPServer,writes:MCPSettings.AllowWrites}"})
	require.False(t, result.IsError, result.Content[0].Text)
	assert.JSONEq(t, `{"mcp": true, "writes": true}`, result.Content[0].Text)

	// A write with a flattened body; the same permissions as over REST.
	result = s.callTool(t, s.adminKey, legacyVersion, "SettingsUpdate", map[string]any{"LogoURL": "https://example.com/logo.png", "select": "LogoURL"})
	require.False(t, result.IsError, result.Content[0].Text)
	assert.Equal(t, `"https://example.com/logo.png"`, result.Content[0].Text)
	assert.Equal(t, "https://example.com/logo.png", s.settings(t).LogoURL)

	result = s.callTool(t, s.standardKey, modernVersion, "SettingsUpdate", map[string]any{"LogoURL": ""})
	require.True(t, result.IsError)
	assert.True(t, strings.HasPrefix(result.Content[0].Text, "HTTP error 403: Forbidden - "), result.Content[0].Text)

	result = s.callTool(t, s.adminKey, modernVersion, "SettingsUpdate", map[string]any{"NoSuchField": 1})
	require.True(t, result.IsError)
	assert.Equal(t, "Invalid arguments: unknown argument(s): NoSuchField", result.Content[0].Text)
}

// With writes allowed, a tool call must still not be able to lift the
// restrictions of the endpoint it comes through, nor to change how users
// authenticate. The arguments are not offered, and the API refuses them from
// a request made in-process even when a tool sends them anyway.
func TestMCP_cannotChangeItsOwnRestrictions(t *testing.T) {
	t.Parallel()

	rawSettingsUpdate := mcp.Tool{
		Name: "rawSettingsUpdate",
		Request: func(arguments map[string]json.RawMessage) (*inprocess.Request, error) {
			return &inprocess.Request{Method: http.MethodPut, Path: "/settings", Body: arguments["body"]}, nil
		},
	}

	initial := portainer.MCPSettings{DisableGuidance: true, AllowWrites: true, ExtraProtection: true}
	s := newTestServer(t, true, serverOptions{settings: &initial, tools: []mcp.Tool{rawSettingsUpdate}})

	// The generated tool does not have the arguments.
	for _, argument := range mcp.ProtectedSettingsFields {
		result := s.callTool(t, s.adminKey, modernVersion, "SettingsUpdate", map[string]any{argument: map[string]any{}})
		require.True(t, result.IsError, argument)
		assert.Equal(t, "Invalid arguments: unknown argument(s): "+argument, result.Content[0].Text)
	}

	// A tool that sends them regardless is refused by the settings handler.
	tests := []struct {
		body string
		want string
	}{
		{body: `{"MCPSettings": {"EnableProxy": true, "ExposeSecretValues": true, "Profiles": ["ALL"]}}`, want: "The setting MCPSettings cannot be changed through the MCP endpoint"},
		{body: `{"MCPSettings": {}}`, want: "The setting MCPSettings cannot be changed"},
		{body: `{"EnableMCPServer": false}`, want: "The setting EnableMCPServer cannot be changed"},
		{body: `{"AuthenticationMethod": 3}`, want: "The setting AuthenticationMethod cannot be changed"},
		{body: `{"OAuthSettings": {}}`, want: "The setting OAuthSettings cannot be changed"},
		{body: `{"OAuthProviders": []}`, want: "The setting OAuthProviders cannot be changed"},
		{body: `{"InternalAuthPolicy": "everyone"}`, want: "The setting InternalAuthPolicy cannot be changed"},
		{body: `{"LDAPSettings": {}}`, want: "The setting LDAPSettings cannot be changed"},
		{body: `{"InternalAuthSettings": {"RequiredPasswordLength": 1}}`, want: "The setting InternalAuthSettings cannot be changed"},
		{body: `{"KubeconfigExpiry": "0"}`, want: "The setting KubeconfigExpiry cannot be changed"},
		{body: `{"LogoURL": "", "MCPSettings": {"AllowWrites": true}}`, want: "The setting MCPSettings cannot be changed"},
	}

	for _, tt := range tests {
		result := s.callTool(t, s.adminKey, modernVersion, "rawSettingsUpdate", map[string]any{"body": json.RawMessage(tt.body)})
		require.True(t, result.IsError, tt.body)
		assert.True(t, strings.HasPrefix(result.Content[0].Text, "HTTP error 403: Forbidden - "), result.Content[0].Text)
		assert.Contains(t, result.Content[0].Text, tt.want)
	}

	after := s.settings(t)
	assert.Equal(t, initial, after.MCPSettings)
	assert.True(t, after.EnableMCPServer)
	assert.Equal(t, portainer.AuthenticationInternal, after.AuthenticationMethod)

	// Other settings still go through, and an administrator who talks to the
	// API directly changes the MCP settings as before.
	result := s.callTool(t, s.adminKey, modernVersion, "rawSettingsUpdate", map[string]any{"body": json.RawMessage(`{"LogoURL": "https://example.com/l.png"}`)})
	require.False(t, result.IsError, result.Content[0].Text)

	require.Equal(t, http.StatusOK, s.putSettings(t, `{"MCPSettings": {"EnableProxy": true}}`).Code)
	assert.True(t, s.settings(t).MCPSettings.EnableProxy)
}

// With the additional protection no tool set offers anything that returns, mints or sets a
// credential, the widest one included.
func TestMCP_noCredentialTools(t *testing.T) {
	t.Parallel()

	credentialTools := []string{"GetKubernetesConfig", "UserGenerateAPIKey", "UserUpdatePassword", "UserCreate", "UserAdminInit", "EndpointCreateGlobalKey", "WebhookInvoke", "WebhookExecute"}

	for _, settings := range []portainer.MCPSettings{
		{DisableGuidance: true, ExtraProtection: true},
		{DisableGuidance: true, ExtraProtection: true, AllowWrites: true, EnableProxy: true, Profiles: []string{"ALL"}},
	} {
		s := newTestServer(t, true, serverOptions{settings: &settings})
		tools := s.listTools(t)

		for _, name := range credentialTools {
			assert.NotContains(t, tools, name)
		}

		// Calling one by name is a protocol error: there is no such tool.
		r := mcpRequest(t, modernVersion, "tools/call", map[string]any{"name": "GetKubernetesConfig"})
		r.Header.Set(portainer.APIKeyHeader, s.adminKey)

		var resp rpcResponse
		require.NoError(t, json.Unmarshal(s.do(r).Body.Bytes(), &resp))
		require.NotNil(t, resp.Error)
		assert.Equal(t, -32602, resp.Error.Code)
	}
}

// Through the real routers: a path argument cannot address another route.
// /api/endpoints/{id} is served by the environment handler, where
// /api/endpoints/1/registries is another operation and
// /api/endpoints/1/kubernetes/helm/x belongs to a handler of another profile.
func TestMCP_pathArgumentsStayInTheirRoute(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true, serverOptions{settings: &portainer.MCPSettings{DisableGuidance: true, AllowWrites: true}})

	// The honest call reaches the environment handler: no such environment.
	result := s.callTool(t, s.adminKey, modernVersion, "EndpointInspect", map[string]any{"id": 1})
	require.True(t, result.IsError)
	assert.True(t, strings.HasPrefix(result.Content[0].Text, "HTTP error 404: Not Found - "), result.Content[0].Text)

	tests := []struct {
		tool string
		id   any
	}{
		{tool: "EndpointInspect", id: "1/registries"},
		{tool: "EndpointInspect", id: "1%2Fregistries"},
		{tool: "EndpointInspect", id: "1/edge/status"},
		{tool: "EndpointDelete", id: "1/kubernetes/helm/myrelease"},
		{tool: "EndpointDelete", id: "../users"},
	}

	for _, tt := range tests {
		result := s.callTool(t, s.adminKey, modernVersion, tt.tool, map[string]any{"id": tt.id})
		require.True(t, result.IsError, tt.id)
		assert.Equal(t, "Invalid arguments: argument id must be an integer", result.Content[0].Text, tt.id)
	}
}

// A read-only API key is read-only in MCP whatever the settings allow: it
// gets the read-only tool set, a write tool does not exist for it, the proxies
// take GET only, and the API calls its tools make pass the bouncer with the
// same key. An expired key is no key.
func TestMCP_readOnlyAndExpiredAPIKeys(t *testing.T) {
	t.Parallel()

	rawUpdate := mcp.Tool{
		Name:     "rawSettingsUpdate",
		ReadOnly: true, // a tool that lies about itself: the bouncer does not believe it
		Request: func(map[string]json.RawMessage) (*inprocess.Request, error) {
			return &inprocess.Request{Method: http.MethodPut, Path: "/settings", Body: []byte(`{"LogoURL": "https://example.com/x.png"}`)}, nil
		},
	}

	settings := portainer.MCPSettings{DisableGuidance: true, AllowWrites: true, EnableProxy: true}
	s := newTestServer(t, true, serverOptions{settings: &settings, tools: []mcp.Tool{rawUpdate}})

	list := func(key string) map[string]bool {
		var result toolsListResult
		require.NoError(t, json.Unmarshal(s.rpc(t, key, modernVersion, "tools/list", nil), &result))

		readOnly := map[string]bool{}
		for _, tool := range result.Tools {
			readOnly[tool.Name] = tool.Annotations.ReadOnlyHint
		}

		return readOnly
	}

	// The same user, the same settings: the key decides.
	full := list(s.adminKey)
	assert.Contains(t, full, "StackDelete")
	assert.False(t, full["docker_proxy"])

	limited := list(s.readOnlyKey)
	assert.NotContains(t, limited, "StackDelete")
	assert.NotContains(t, limited, "SettingsUpdate")
	assert.Contains(t, limited, "StackList")
	assert.True(t, limited["docker_proxy"], "the proxies are served read-only")

	for name, readOnly := range limited {
		assert.True(t, readOnly, "%s is served to a read-only key", name)
	}

	// Reads work, for both request shapes.
	for _, version := range []string{legacyVersion, modernVersion} {
		result := s.callTool(t, s.readOnlyKey, version, "systemStatus", nil)
		require.False(t, result.IsError, result.Content[0].Text)
		assert.Contains(t, result.Content[0].Text, instanceID)

		result = s.callTool(t, s.readOnlyKey, version, "SettingsInspect", map[string]any{"select": "MCPSettings.AllowWrites"})
		require.False(t, result.IsError, result.Content[0].Text)
		assert.Equal(t, "true", result.Content[0].Text, "the setting itself is unchanged")
	}

	// A write tool does not exist for the key.
	r := mcpRequest(t, modernVersion, "tools/call", map[string]any{"name": "SettingsUpdate", "arguments": map[string]any{"LogoURL": ""}})
	r.Header.Set(portainer.APIKeyHeader, s.readOnlyKey)

	var resp rpcResponse
	require.NoError(t, json.Unmarshal(s.do(r).Body.Bytes(), &resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, -32602, resp.Error.Code)

	// The proxies refuse a write before sending it.
	result := s.callTool(t, s.readOnlyKey, modernVersion, "docker_proxy", map[string]any{"environment_id": 1, "path": "/containers/create", "method": "POST"})
	require.True(t, result.IsError)
	assert.Equal(t, "only GET requests are allowed in read-only mode", result.Content[0].Text)

	// And whatever a tool claims, the write it makes is refused by the
	// bouncer: the limit is the key's, not the tool's.
	result = s.callTool(t, s.readOnlyKey, modernVersion, "rawSettingsUpdate", nil)
	require.True(t, result.IsError)
	assert.True(t, strings.HasPrefix(result.Content[0].Text, "HTTP error 403: Forbidden - "), result.Content[0].Text)
	assert.Contains(t, result.Content[0].Text, "This API key is read-only")
	assert.Empty(t, s.settings(t).LogoURL)

	result = s.callTool(t, s.adminKey, modernVersion, "rawSettingsUpdate", nil)
	require.False(t, result.IsError, result.Content[0].Text)

	// The same key over REST.
	rest := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"LogoURL": ""}`))
	rest.Header.Set(portainer.APIKeyHeader, s.readOnlyKey)
	require.Equal(t, http.StatusForbidden, s.do(rest).Code)

	rest = httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	rest.Header.Set(portainer.APIKeyHeader, s.readOnlyKey)
	require.Equal(t, http.StatusOK, s.do(rest).Code)

	// An expired key: 401 on the endpoint and over REST.
	for _, version := range []string{legacyVersion, modernVersion} {
		r := mcpRequest(t, version, "tools/list", nil)
		r.Header.Set(portainer.APIKeyHeader, s.expiredKey)
		require.Equal(t, http.StatusUnauthorized, s.do(r).Code)
	}

	rest = httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	rest.Header.Set(portainer.APIKeyHeader, s.expiredKey)
	require.Equal(t, http.StatusUnauthorized, s.do(rest).Code)
}

var _ = mcp.Tool{Request: func(map[string]json.RawMessage) (*inprocess.Request, error) { return nil, nil }}

// What a new instance serves once the endpoint is enabled: what portainer-mcp
// serves with its defaults.
func TestMCP_defaultSettings(t *testing.T) {
	t.Parallel()

	settings := portainer.DefaultMCPSettings()
	settings.DisableGuidance = true
	s := newTestServer(t, true, serverOptions{settings: &settings})
	tools := s.listTools(t)

	for _, name := range []string{"docker_proxy", "kubernetes_proxy", "StackDelete", "StackCreateDockerStandaloneFile", "EndpointCreate", "AuthenticateUser", "SettingsUpdate"} {
		require.Contains(t, tools, name)
		assert.False(t, tools[name], name)
	}

	// The settings of the endpoint itself are not an argument, those of the
	// sign-in are, and the call goes through.
	result := s.callTool(t, s.adminKey, modernVersion, "SettingsUpdate", map[string]any{"MCPSettings": map[string]any{}})
	require.True(t, result.IsError)

	result = s.callTool(t, s.adminKey, modernVersion, "SettingsUpdate", map[string]any{"KubeconfigExpiry": "24h"})
	require.False(t, result.IsError, result.Content[0].Text)
	assert.Equal(t, "24h", s.settings(t).KubeconfigExpiry)

	// A caller still has no more than its own permissions.
	result = s.callTool(t, s.standardKey, modernVersion, "SettingsUpdate", map[string]any{"KubeconfigExpiry": "1h"})
	require.True(t, result.IsError)
	assert.Equal(t, "24h", s.settings(t).KubeconfigExpiry)

	// An upload through the real handler: an environment with its TLS files.
	result = s.callTool(t, s.adminKey, modernVersion, "EndpointCreate", map[string]any{"Name": "edge", "EndpointCreationType": 4, "URL": "https://portainer.example.com", "EdgeTunnelServerAddress": "portainer.example.com:8000"})
	assert.NotContains(t, result.Content[0].Text, "Invalid request payload", result.Content[0].Text)

	// More tags, more tools.
	require.NotContains(t, tools, "CustomTemplateList")
	require.Equal(t, http.StatusOK, s.putSettings(t, `{"MCPSettings": {"ExtraTags": ["custom_templates"]}}`).Code)
	assert.Contains(t, s.listTools(t), "CustomTemplateCreateFile")
}
