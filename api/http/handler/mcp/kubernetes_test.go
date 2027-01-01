package mcp

import (
	"net/http"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/docs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// No cluster was available when this was written, so these tests put a
// stand-in for the API behind the dispatcher: the routes of the Kubernetes
// handlers and of the environment proxy, answering with the payloads a
// cluster returns.
const (
	k8sNamespaceList = `{"kind": "NamespaceList", "items": [{"metadata": {"name": "default"}}, {"metadata": {"name": "kube-system"}}]}`

	// The raw API shape, as kubernetes_proxy returns it.
	k8sPodList = `{"kind": "PodList", "items": [{
		"metadata": {"name": "web-0", "namespace": "default"},
		"spec": {"nodeName": "node-1", "containers": [{"name": "web", "env": [
			{"name": "DB_PASSWORD", "value": "hunter2"},
			{"name": "API_TOKEN", "valueFrom": {"secretKeyRef": {"name": "web", "key": "token"}}}
		]}]},
		"status": {"phase": "Running"}
	}]}`

	// The shape of Portainer's own Kubernetes handlers: a bare list.
	portainerNamespaces  = `[{"Id": "1", "Name": "default", "IsSystem": false}, {"Id": "2", "Name": "kube-system", "IsSystem": true}]`
	portainerDeployments = `[{"name": "web", "namespace": "default", "containers": [{"name": "web", "image": "nginx", "env": [{"name": "DB_PASSWORD", "value": "hunter2"}]}]}]`

	k8sSecret = `{"kind": "Secret", "metadata": {"name": "web", "namespace": "default"}, "type": "Opaque", "data": {"token": "aHVudGVyMg=="}}`

	k8sSecretList = `{"kind": "SecretList", "items": [{"metadata": {"name": "web"}, "data": {"token": "aHVudGVyMg=="}}, {"metadata": {"name": "raw"}, "stringData": {"plain": "hunter2"}}]}`
	k8sConfigMap  = `{"kind": "ConfigMap", "metadata": {"name": "web"}, "data": {"app.properties": "mode=prod"}}`

	// Portainer's own shapes: Secrets and ConfigMaps look alike.
	portainerSecret     = `{"Name": "web", "Namespace": "default", "SecretType": "Opaque", "Data": {"token": "aHVudGVyMg=="}}`
	portainerSecrets    = `[` + portainerSecret + `]`
	portainerConfigMaps = `[{"Name": "web", "Namespace": "default", "Data": {"app.properties": "mode=prod"}}]`

	oneRedacted = "[1 secret value(s) redacted; an administrator can enable ExposeSecretValues in the Portainer MCP settings to disclose them]"
)

func kubernetesAPI(t *testing.T) http.HandlerFunc {
	t.Helper()

	routes := map[string]string{
		"GET /api/kubernetes/2/namespaces":                                         portainerNamespaces,
		"GET /api/kubernetes/2/deployments":                                        portainerDeployments,
		"GET /api/endpoints/2/kubernetes/api/v1/namespaces":                        k8sNamespaceList,
		"GET /api/endpoints/2/kubernetes/api/v1/pods":                              k8sPodList,
		"GET /api/endpoints/2/kubernetes/api/v1/namespaces/default/secrets/web":    k8sSecret,
		"GET /api/endpoints/2/kubernetes/api/v1/secrets":                           k8sSecretList,
		"GET /api/endpoints/2/kubernetes/api/v1/namespaces/default/configmaps/web": k8sConfigMap,
		"GET /api/kubernetes/2/secrets":                                            portainerSecrets,
		"GET /api/kubernetes/2/namespaces/default/secrets/web":                     portainerSecret,
		"GET /api/kubernetes/2/configmaps":                                         portainerConfigMaps,
	}

	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.Method+" "+r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

func generatedTool(t *testing.T, name string) Tool {
	t.Helper()

	tools, err := toolsFromSpec(docs.OpenAPI, true)
	require.NoError(t, err)

	for _, tool := range tools {
		if tool.Name == name {
			return tool
		}
	}

	t.Fatalf("no generated tool %s", name)

	return Tool{}
}

func TestCallTool_kubernetes(t *testing.T) {
	t.Parallel()

	kubernetesProxy := func(readOnly bool) Tool { return proxyTools(readOnly, true)[1] }

	tests := []struct {
		name      string
		tool      Tool
		arguments string
		expose    bool
		want      []string
		wantError bool
		wantURI   string
	}{
		{
			name:      "namespaces through the generated tool",
			tool:      generatedTool(t, "GetKubernetesNamespaces"),
			arguments: `{"id": 2, "select": "[?!IsSystem].Name"}`,
			want:      []string{`["default"]`},
			wantURI:   "/api/kubernetes/2/namespaces",
		},
		{
			name:      "namespaces through the proxy",
			tool:      kubernetesProxy(true),
			arguments: `{"environment_id": 2, "path": "/api/v1/namespaces", "select": "items[].metadata.name"}`,
			want:      []string{`["default","kube-system"]`},
			wantURI:   "/api/endpoints/2/kubernetes/api/v1/namespaces",
		},
		{
			name:      "pods through the proxy, with the projection its description gives",
			tool:      kubernetesProxy(true),
			arguments: `{"environment_id": 2, "path": "/api/v1/pods", "select": "items[].{name:metadata.name,ns:metadata.namespace,phase:status.phase,node:spec.nodeName}"}`,
			want:      []string{`[{"name":"web-0","node":"node-1","ns":"default","phase":"Running"}]`},
			wantURI:   "/api/endpoints/2/kubernetes/api/v1/pods",
		},
		{
			// The value is redacted, the reference to a Secret is kept: it
			// names where the secret is, it is not the secret.
			name:      "pod env through the proxy is redacted",
			tool:      kubernetesProxy(true),
			arguments: `{"environment_id": 2, "path": "/api/v1/pods", "select": "items[0].spec.containers[0].env"}`,
			want: []string{`[{"name":"DB_PASSWORD","value":"[REDACTED]"},{"name":"API_TOKEN","valueFrom":{"secretKeyRef":{"key":"token","name":"web"}}}]` +
				"\n\n" + oneRedacted},
		},
		{
			name:      "pod env through the proxy cannot be reached around the redaction",
			tool:      kubernetesProxy(true),
			arguments: `{"environment_id": 2, "path": "/api/v1/pods", "select": "items[].spec.containers[].env[].value"}`,
			want:      []string{`["[REDACTED]"]` + "\n\n" + oneRedacted},
		},
		{
			name:      "pod env through the proxy when the setting exposes values",
			tool:      kubernetesProxy(true),
			arguments: `{"environment_id": 2, "path": "/api/v1/pods", "select": "items[].spec.containers[].env[].value"}`,
			expose:    true,
			want:      []string{`["hunter2"]`},
		},
		{
			name:      "container env through a generated tool is redacted",
			tool:      generatedTool(t, "getAllKubernetesDeployments"),
			arguments: `{"id": 2, "select": "[].containers[].env[]"}`,
			want:      []string{`[{"name":"DB_PASSWORD","value":"[REDACTED]"}]`, oneRedacted},
			wantURI:   "/api/kubernetes/2/deployments",
		},
		{
			name:      "container env through a generated tool when the setting exposes values",
			tool:      generatedTool(t, "getAllKubernetesDeployments"),
			arguments: `{"id": 2, "select": "[].containers[].env[].value"}`,
			expose:    true,
			want:      []string{`["hunter2"]`},
		},
		{
			name:      "a write through the proxy is refused in read-only mode",
			tool:      kubernetesProxy(true),
			arguments: `{"environment_id": 2, "path": "/api/v1/namespaces", "method": "POST", "body": {"metadata": {"name": "x"}}}`,
			want:      []string{"only GET requests are allowed in read-only mode"},
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := newPipeline(kubernetesAPI(t))
			p.settings = portainer.MCPSettings{DisableGuidance: true, ExtraProtection: true, ExposeSecretValues: tt.expose}

			texts, isError := p.call(t, tt.tool, tt.arguments)
			require.Equal(t, tt.wantError, isError, texts)
			assert.Equal(t, tt.want, texts)

			if tt.wantError {
				assert.Empty(t, p.received(), "the refused call must not reach the API")
			}

			if tt.wantURI != "" {
				require.Len(t, p.received(), 1)
				assert.Equal(t, tt.wantURI, p.received()[0].URL.Path)
			}
		})
	}
}

// The data of a Secret is redacted like env values: through the proxy for a
// single object and for a list, and through the Secret tools, whose objects
// do not say that they are Secrets. ConfigMaps are not secrets and are
// returned as they are.
func TestCallTool_kubernetesSecrets(t *testing.T) {
	t.Parallel()

	kubernetesProxy := proxyTools(true, true)[1]

	tests := []struct {
		name      string
		tool      Tool
		arguments string
		expose    bool
		want      []string
	}{
		{
			name:      "one Secret through the proxy",
			tool:      kubernetesProxy,
			arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/secrets/web", "select": "{name:metadata.name,data:data}"}`,
			want:      []string{`{"data":{"token":"[REDACTED]"},"name":"web"}` + "\n\n" + oneRedacted},
		},
		{
			name:      "a projection of the value itself",
			tool:      kubernetesProxy,
			arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/secrets/web", "select": "data.token"}`,
			want:      []string{`"[REDACTED]"` + "\n\n" + oneRedacted},
		},
		{
			name:      "a list of Secrets through the proxy",
			tool:      kubernetesProxy,
			arguments: `{"environment_id": 2, "path": "/api/v1/secrets", "select": "items[].[data, stringData][]"}`,
			want:      []string{`[{"token":"[REDACTED]"},{"plain":"[REDACTED]"}]` + "\n\n" + strings.Replace(oneRedacted, "[1 ", "[2 ", 1)},
		},
		{
			name:      "one Secret through the proxy when the setting exposes values",
			tool:      kubernetesProxy,
			arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/secrets/web", "select": "data.token"}`,
			expose:    true,
			want:      []string{`"aHVudGVyMg=="`},
		},
		{
			name:      "Secrets through the generated tool",
			tool:      generatedTool(t, "GetKubernetesSecrets"),
			arguments: `{"id": 2, "isUsed": true, "select": "[].{name:Name,data:Data}"}`,
			want:      []string{`[{"data":{"token":"[REDACTED]"},"name":"web"}]`, oneRedacted},
		},
		{
			name:      "one Secret through the generated tool",
			tool:      generatedTool(t, "GetKubernetesSecret"),
			arguments: `{"id": 2, "namespace": "default", "secret": "web", "select": "Data.token"}`,
			want:      []string{`"[REDACTED]"`, oneRedacted},
		},
		{
			name:      "Secrets through the generated tool when the setting exposes values",
			tool:      generatedTool(t, "GetKubernetesSecrets"),
			arguments: `{"id": 2, "isUsed": true, "select": "[].Data.token"}`,
			expose:    true,
			want:      []string{`["aHVudGVyMg=="]`},
		},
		{
			name:      "ConfigMaps through the generated tool are not redacted",
			tool:      generatedTool(t, "GetAllKubernetesConfigMaps"),
			arguments: `{"id": 2, "isUsed": true, "select": "[].Data"}`,
			want:      []string{`[{"app.properties":"mode=prod"}]`},
		},
		{
			name:      "a ConfigMap through the proxy is not redacted",
			tool:      kubernetesProxy,
			arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/configmaps/web", "select": "data"}`,
			want:      []string{`{"app.properties":"mode=prod"}`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := newPipeline(kubernetesAPI(t))
			p.settings = portainer.MCPSettings{DisableGuidance: true, ExtraProtection: true, ExposeSecretValues: tt.expose}

			texts, isError := p.call(t, tt.tool, tt.arguments)
			require.False(t, isError, texts)
			assert.Equal(t, tt.want, texts)
		})
	}
}

// A response for a Secret that is not one JSON document cannot be redacted
// and is withheld, whatever made the API answer that way. Text from anything
// else, such as pod logs, still passes.
func TestCallTool_kubernetesSecretsOnlyAsJSON(t *testing.T) {
	t.Parallel()

	const (
		yamlSecret  = "apiVersion: v1\nkind: Secret\ndata:\n  token: aHVudGVyMg==\n"
		watchEvents = `{"type":"ADDED","object":{"kind":"Secret","data":{"token":"aHVudGVyMg=="}}}` + "\n" + `{"type":"MODIFIED","object":{"kind":"Secret","data":{"token":"aHVudGVyMg=="}}}` + "\n"
	)

	api := func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "application/json", r.Header.Get("Accept"), "the API is always asked for JSON")

		switch {
		case strings.HasSuffix(r.URL.Path, "/secrets/web"):
			_, _ = w.Write([]byte(yamlSecret))
		case strings.HasSuffix(r.URL.Path, "/secrets"):
			_, _ = w.Write([]byte(watchEvents))
		default:
			_, _ = w.Write([]byte("log line with token=abc\n"))
		}
	}

	kubernetesProxy := proxyTools(true, true)[1]

	// An encoded segment is the same segment.
	for _, path := range []string{"/api/v1/namespaces/default/secrets/web", "/api/v1/namespaces/default/secrets", "/api/v1/SECRETS", "/api/v1/namespaces/default/%73ecrets", "/api/v1/namespaces/default/s%65crets/web"} {
		for _, selectArgument := range []string{``, `, "select": "data"`} {
			p := newPipeline(api)

			texts, isError := p.call(t, kubernetesProxy, `{"environment_id": 2, "path": "`+path+`"`+selectArgument+`}`)
			require.True(t, isError, path)
			assert.Equal(t, []string{"the response for a Secret was not a JSON document and is withheld, because its secret values could not be redacted. A Portainer administrator can lift this by turning off ExtraProtection or enabling ExposeSecretValues in the MCP settings"}, texts)
			assert.NotContains(t, texts[0], "aHVudGVyMg")
		}
	}

	// The caller cannot ask for another representation or for a watch.
	p := newPipeline(func(http.ResponseWriter, *http.Request) { t.Error("must not reach the API") })

	for arguments, want := range map[string]string{
		`{"environment_id": 2, "path": "/api/v1/namespaces/default/secrets/web", "headers": {"Accept": "application/yaml"}}`: `header "Accept" is not allowed`,
		`{"environment_id": 2, "path": "/api/v1/secrets", "query_params": {"watch": "true", "timeoutSeconds": "1"}}`:         "watch requests are not available",
		`{"environment_id": 2, "path": "/api/v1/watch/secrets"}`:                                                             "watch requests are not available",
		`{"environment_id": 2, "path": "/api/v1/%77atch/%73ecrets"}`:                                                         "watch requests are not available",
	} {
		texts, isError := p.call(t, kubernetesProxy, arguments)
		require.True(t, isError, arguments)
		assert.Contains(t, texts[0], want)
	}

	// With the values exposed there is nothing to protect.
	p = newPipeline(api)
	p.settings.ExposeSecretValues = true

	texts, isError := p.call(t, kubernetesProxy, `{"environment_id": 2, "path": "/api/v1/namespaces/default/secrets/web"}`)
	require.False(t, isError)
	assert.Equal(t, []string{yamlSecret}, texts)

	// Pod logs are text and are not Secrets.
	p = newPipeline(api)

	texts, isError = p.call(t, kubernetesProxy, `{"environment_id": 2, "path": "/api/v1/namespaces/default/pods/web-0/log"}`)
	require.False(t, isError)
	assert.Equal(t, []string{"log line with token=abc\n"}, texts)
}
