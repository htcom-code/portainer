package mcp

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProxyBuildRequest(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		kind        string
		readOnly    bool
		arguments   string
		wantMethod  string
		wantPath    string
		wantQuery   string
		wantHeaders map[string]string
		wantBody    string
		wantErr     string
	}{
		{
			name:       "GET by default",
			kind:       "docker",
			arguments:  `{"environment_id": 3, "path": "/containers/json"}`,
			wantMethod: http.MethodGet,
			wantPath:   "/endpoints/3/docker/containers/json",
		},
		{
			name:        "kubernetes path, method in any case",
			kind:        "kubernetes",
			arguments:   `{"environment_id": 2, "path": "/api/v1/pods", "method": "delete"}`,
			wantMethod:  http.MethodDelete,
			wantPath:    "/endpoints/2/kubernetes/api/v1/pods",
			wantHeaders: map[string]string{"Accept": "application/json"},
		},
		{
			// Native values are stringified; a nested object becomes the JSON
			// string that Docker's filters parameter expects; null is dropped.
			name:       "query parameters as an object",
			kind:       "docker",
			arguments:  `{"environment_id": 3, "path": "/containers/json", "query_params": {"all": true, "limit": 5, "filters": {"status": ["running"]}, "name": "web", "skip": null}}`,
			wantMethod: http.MethodGet,
			wantPath:   "/endpoints/3/docker/containers/json",
			wantQuery:  "all=true&filters=%7B%22status%22%3A+%5B%22running%22%5D%7D&limit=5&name=web",
		},
		{
			// Some clients send an object argument as a JSON string.
			name:       "query parameters as a JSON string",
			kind:       "docker",
			arguments:  `{"environment_id": 3, "path": "/containers/json", "query_params": "{\"all\": true}"}`,
			wantMethod: http.MethodGet,
			wantPath:   "/endpoints/3/docker/containers/json",
			wantQuery:  "all=true",
		},
		{
			name:        "object body gets a JSON content type",
			kind:        "docker",
			arguments:   `{"environment_id": 3, "path": "/containers/create", "method": "POST", "body": {"Image": "nginx"}}`,
			wantMethod:  http.MethodPost,
			wantPath:    "/endpoints/3/docker/containers/create",
			wantHeaders: map[string]string{"Content-Type": "application/json"},
			wantBody:    `{"Image": "nginx"}`,
		},
		{
			name:        "string body is forwarded as it is, the caller's content type wins",
			kind:        "kubernetes",
			arguments:   `{"environment_id": 2, "path": "/api/v1/namespaces/default/pods/p", "method": "PATCH", "headers": {"content-type": "application/merge-patch+json", "X-Extra": 1}, "body": "{\"metadata\":{}}"}`,
			wantMethod:  http.MethodPatch,
			wantPath:    "/endpoints/2/kubernetes/api/v1/namespaces/default/pods/p",
			wantHeaders: map[string]string{"Content-Type": "application/merge-patch+json", "X-Extra": "1", "Accept": "application/json"},
			wantBody:    `{"metadata":{}}`,
		},
		{name: "array body", kind: "docker", arguments: `{"environment_id": 3, "path": "/x", "method": "POST", "body": [1, 2]}`, wantMethod: http.MethodPost, wantPath: "/endpoints/3/docker/x", wantHeaders: map[string]string{"Content-Type": "application/json"}, wantBody: `[1, 2]`},
		{name: "plain text body", kind: "docker", arguments: `{"environment_id": 3, "path": "/x", "method": "POST", "body": "hello"}`, wantMethod: http.MethodPost, wantPath: "/endpoints/3/docker/x", wantHeaders: map[string]string{"Content-Type": "application/json"}, wantBody: `hello`},
		{name: "a dotted segment that is not '..' is fine", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/apis/apps/v1/namespaces/a..b/deployments"}`, wantMethod: http.MethodGet, wantPath: "/endpoints/2/kubernetes/apis/apps/v1/namespaces/a..b/deployments", wantHeaders: map[string]string{"Accept": "application/json"}},

		{name: "path without leading slash", kind: "docker", arguments: `{"environment_id": 3, "path": "containers/json"}`, wantErr: "path must start with a leading slash"},
		{name: "missing path", kind: "docker", arguments: `{"environment_id": 3}`, wantErr: "path must start with a leading slash"},
		{name: "query string in the path", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers/json?all=1"}`, wantErr: "path must not contain '?' or '#'; use `query_params` for query strings"},
		{name: "fragment in the path", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers#x"}`, wantErr: "path must not contain '?' or '#'; use `query_params` for query strings"},
		{name: "parent segment", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers/../../../users"}`, wantErr: "path must not contain '.' or '..' segments"},
		// The router and the upstream API see the path decoded, so every
		// check is made on the decoded form.
		{name: "encoded parent segment", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers/%2e%2e/%2E%2E/users"}`, wantErr: "path must not contain '.' or '..' segments"},
		{name: "half-encoded parent segment", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers/.%2e/users"}`, wantErr: "path must not contain '.' or '..' segments"},
		{name: "parent segment behind an encoded slash", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers%2f..%2fusers"}`, wantErr: "path must not contain '.' or '..' segments"},
		{name: "current segment", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers/./json"}`, wantErr: "path must not contain '.' or '..' segments"},
		{name: "double encoding", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers/%252e%252e/users"}`, wantErr: "path must not contain an encoded '%'"},
		{name: "invalid encoding", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers/%zz"}`, wantErr: "path has an invalid percent-encoding"},
		{name: "encoded query separator", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers/json%3Fall=1"}`, wantErr: "path must not contain an encoded '?' or '#'"},
		{name: "encoded control character", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers/a%0Ab"}`, wantErr: "path must not contain control characters"},
		{name: "kubernetes: encoded legacy watch path", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/%77atch/%73ecrets"}`, wantErr: "watch requests are not available with the additional protection"},
		{name: "kubernetes: encoded group watch path", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/apis/apps/v1/watc%68/deployments"}`, wantErr: "watch requests are not available with the additional protection"},
		// An encoded character that is legitimate keeps working: it reaches
		// the API in the canonical encoding of what was checked.
		{name: "encoded slash in an image name", kind: "docker", arguments: `{"environment_id": 3, "path": "/images/registry.example.com%2Fteam%2Fapp/json"}`, wantMethod: http.MethodGet, wantPath: "/endpoints/3/docker/images/registry.example.com/team/app/json"},
		{name: "encoded space", kind: "docker", arguments: `{"environment_id": 3, "path": "/volumes/my%20volume"}`, wantMethod: http.MethodGet, wantPath: "/endpoints/3/docker/volumes/my%20volume"},
		{name: "needlessly encoded letters", kind: "docker", arguments: `{"environment_id": 3, "path": "/%63ontainers/json"}`, wantMethod: http.MethodGet, wantPath: "/endpoints/3/docker/containers/json"},
		{name: "missing environment", kind: "docker", arguments: `{"path": "/x"}`, wantErr: "environment_id must be an integer"},
		{name: "environment is not a number", kind: "docker", arguments: `{"environment_id": "1/../2", "path": "/x"}`, wantErr: "environment_id must be an integer"},
		{name: "API key header", kind: "docker", arguments: `{"environment_id": 3, "path": "/x", "headers": {"X-API-Key": "k"}}`, wantErr: `header "X-API-Key" is not allowed`},
		{name: "authorization header", kind: "docker", arguments: `{"environment_id": 3, "path": "/x", "headers": {"AUTHORIZATION": "Bearer t"}}`, wantErr: `header "AUTHORIZATION" is not allowed`},
		{name: "cookie header", kind: "docker", arguments: `{"environment_id": 3, "path": "/x", "headers": {"cookie": "a=b"}}`, wantErr: `header "cookie" is not allowed`},
		{name: "host header", kind: "docker", arguments: `{"environment_id": 3, "path": "/x", "headers": {"Host": "evil"}}`, wantErr: `header "Host" is not allowed`},
		{name: "headers are not an object", kind: "docker", arguments: `{"environment_id": 3, "path": "/x", "headers": [1]}`, wantErr: "headers: expected a JSON object"},
		{name: "query parameters are not JSON", kind: "docker", arguments: `{"environment_id": 3, "path": "/x", "query_params": "all=true"}`, wantErr: "query_params: expected a JSON object"},
		{name: "body encoded twice", kind: "docker", arguments: `{"environment_id": 3, "path": "/x", "method": "POST", "body": "\"{\\\"Image\\\":\\\"nginx\\\"}\""}`, wantErr: "body is a JSON-encoded string containing JSON (encoded twice); send the object itself, or a string encoded once"},
		{name: "body is a number", kind: "docker", arguments: `{"environment_id": 3, "path": "/x", "method": "POST", "body": 5}`, wantErr: "body must be a string or a JSON object or array"},

		// The Kubernetes API is asked for one JSON document, nothing else: a
		// Secret as YAML, as protobuf or as a stream of watch events could
		// not be redacted.
		{name: "kubernetes: Accept is set for the caller", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/secrets/web"}`, wantMethod: http.MethodGet, wantPath: "/endpoints/2/kubernetes/api/v1/namespaces/default/secrets/web", wantHeaders: map[string]string{"Accept": "application/json"}},
		{name: "kubernetes: Accept YAML", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/secrets/web", "headers": {"Accept": "application/yaml"}}`, wantErr: `header "Accept" is not allowed with the additional protection: the Kubernetes API is always asked for JSON`},
		{name: "kubernetes: Accept protobuf, any case", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/secrets", "headers": {"accept": "application/vnd.kubernetes.protobuf"}}`, wantErr: `header "Accept" is not allowed`},
		{name: "kubernetes: watch", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/secrets", "query_params": {"watch": true, "timeoutSeconds": 1}}`, wantErr: "watch requests are not available with the additional protection; list the resources instead"},
		{name: "kubernetes: watch=1", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/secrets", "query_params": {"watch": "1"}}`, wantErr: "watch requests are not available with the additional protection"},
		{name: "kubernetes: legacy watch path", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/watch/namespaces/default/secrets"}`, wantErr: "watch requests are not available with the additional protection"},
		{name: "kubernetes: legacy watch path of a group", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/apis/apps/v1/watch/deployments"}`, wantErr: "watch requests are not available with the additional protection"},
		{name: "kubernetes: watch=false is a list", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/pods", "query_params": {"watch": false}}`, wantMethod: http.MethodGet, wantPath: "/endpoints/2/kubernetes/api/v1/pods", wantQuery: "watch=false", wantHeaders: map[string]string{"Accept": "application/json"}},
		{name: "kubernetes: a namespace named watch", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/watch/pods"}`, wantMethod: http.MethodGet, wantPath: "/endpoints/2/kubernetes/api/v1/namespaces/watch/pods", wantHeaders: map[string]string{"Accept": "application/json"}},
		{name: "docker: Accept is the caller's business", kind: "docker", arguments: `{"environment_id": 3, "path": "/containers/abc/archive", "headers": {"Accept": "application/x-tar"}}`, wantMethod: http.MethodGet, wantPath: "/endpoints/3/docker/containers/abc/archive", wantHeaders: map[string]string{"Accept": "application/x-tar"}},

		{name: "read-only allows GET", kind: "docker", readOnly: true, arguments: `{"environment_id": 3, "path": "/containers/json", "method": "get"}`, wantMethod: http.MethodGet, wantPath: "/endpoints/3/docker/containers/json"},
		{name: "read-only rejects POST", kind: "docker", readOnly: true, arguments: `{"environment_id": 3, "path": "/containers/create", "method": "POST"}`, wantErr: "only GET requests are allowed in read-only mode"},
		{name: "read-only rejects DELETE", kind: "kubernetes", readOnly: true, arguments: `{"environment_id": 3, "path": "/api/v1/pods", "method": "Delete"}`, wantErr: "only GET requests are allowed in read-only mode"},
		{name: "read-only rejects HEAD too", kind: "docker", readOnly: true, arguments: `{"environment_id": 3, "path": "/_ping", "method": "HEAD"}`, wantErr: "only GET requests are allowed in read-only mode"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			target := &proxyTarget{kind: tt.kind, readOnly: tt.readOnly}

			call, err := target.buildRequest(rawArguments(t, tt.arguments), true, false)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantMethod, call.req.Method)
			assert.Equal(t, tt.wantPath, call.req.Path)
			assert.Equal(t, tt.wantQuery, call.req.Query.Encode())
			assert.Equal(t, tt.wantBody, string(call.req.Body))
			assert.Len(t, call.req.Header, len(tt.wantHeaders))

			for name, value := range tt.wantHeaders {
				assert.Equal(t, value, call.req.Header.Get(name), name)
			}
		})
	}
}

func TestProxyTools(t *testing.T) {
	t.Parallel()

	for _, readOnly := range []bool{true, false} {
		tools := proxyTools(readOnly, true)
		require.Len(t, tools, 2)

		for _, tool := range tools {
			// The hint is honest only because read-only mode rejects writes.
			assert.Equal(t, readOnly, tool.ReadOnly, tool.Name)
			assert.Equal(t, readOnly, tool.proxy.readOnly, tool.Name)
			assert.Empty(t, tool.Tags, "the proxies belong to every profile")
			assert.Contains(t, string(tool.InputSchema), `"select"`)
		}

		assert.Equal(t, "docker_proxy", tools[0].Name)
		assert.Equal(t, "kubernetes_proxy", tools[1].Name)
	}
}

// While secret values are hidden, the proxies refuse the requests whose
// response would carry them in a form that cannot be redacted. With the
// values exposed there is nothing to protect and everything is allowed.
func TestProxyBuildRequest_unredactableResponses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		kind      string
		arguments string
		wantErr   string
	}{
		// ps prints the environment of processes on request, in more
		// spellings than a deny list would know.
		{name: "top without arguments", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top"}`},
		{name: "top aux", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top", "query_params": {"ps_args": "aux"}}`},
		{name: "top -ef", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top", "query_params": {"ps_args": " -ef "}}`},
		{name: "top e", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top", "query_params": {"ps_args": "e"}}`, wantErr: `ps_args "e" is not available while secret values are hidden`},
		{name: "top auxe", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top", "query_params": {"ps_args": "auxe"}}`, wantErr: "is not available while secret values are hidden"},
		{name: "top auxeww", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top", "query_params": {"ps_args": "auxeww"}}`, wantErr: "is not available while secret values are hidden"},
		{name: "top axe", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top", "query_params": {"ps_args": "axe"}}`, wantErr: "is not available while secret values are hidden"},
		{name: "top -E", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top", "query_params": {"ps_args": "-E"}}`, wantErr: "is not available while secret values are hidden"},
		{name: "top -o", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top", "query_params": {"ps_args": "-eo pid,args"}}`, wantErr: "is not available while secret values are hidden"},
		{name: "top aux with more", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top", "query_params": {"ps_args": "aux e"}}`, wantErr: "is not available while secret values are hidden"},
		{name: "top with the parameter in another case", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/top", "query_params": {"PS_ARGS": "e"}}`, wantErr: "is not available while secret values are hidden"},
		{name: "top on a versioned path", kind: "docker", arguments: `{"environment_id": 1, "path": "/v1.44/containers/web/top", "query_params": {"ps_args": "e"}}`, wantErr: "is not available while secret values are hidden"},
		{name: "top on an encoded path", kind: "docker", arguments: `{"environment_id": 1, "path": "/v1.44/containers/web/t%6fp", "query_params": {"ps_args": "e"}}`, wantErr: "is not available while secret values are hidden"},
		// /proc/1/environ is a file of the container.
		{name: "container archive", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/archive", "query_params": {"path": "/proc/1/environ"}}`, wantErr: "the files of a container are not available while secret values are hidden"},
		{name: "container archive, versioned", kind: "docker", arguments: `{"environment_id": 1, "path": "/v1.24/containers/web/archive", "query_params": {"path": "/"}}`, wantErr: "the files of a container are not available"},
		{name: "container export", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/export"}`, wantErr: "the files of a container are not available"},
		{name: "swarm unlock key", kind: "docker", arguments: `{"environment_id": 1, "path": "/swarm/unlockkey"}`, wantErr: "the swarm unlock key is not available while secret values are hidden"},
		// A legacy link gives a container a name with a slash in it.
		{name: "top of a linked container", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/parent/alias/top", "query_params": {"ps_args": "e"}}`, wantErr: "is not available while secret values are hidden"},
		{name: "top of a linked container, versioned", kind: "docker", arguments: `{"environment_id": 1, "path": "/v1.44/containers/parent/alias/top", "query_params": {"ps_args": "auxe"}}`, wantErr: "is not available while secret values are hidden"},
		{name: "archive of a linked container", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/parent/alias/archive", "query_params": {"path": "/proc/1/environ"}}`, wantErr: "the files of a container are not available"},
		{name: "export of a linked container", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/a/b/c/export"}`, wantErr: "the files of a container are not available"},
		{name: "inspect of a linked container named like an operation", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/top/archive/json"}`},
		{name: "other container routes", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/top/json"}`},
		{name: "container logs", kind: "docker", arguments: `{"environment_id": 1, "path": "/containers/web/logs", "query_params": {"stdout": true}}`},
		// A workload answers what it likes.
		{name: "pod proxy", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/pods/web-0/proxy/actuator/env"}`, wantErr: "requests to the proxy subresource of pods, services and nodes are not available while secret values are hidden"},
		{name: "service proxy", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/services/web:80/proxy/env"}`, wantErr: "requests to the proxy subresource"},
		{name: "node proxy", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/nodes/node-1/proxy/pods"}`, wantErr: "requests to the proxy subresource"},
		{name: "encoded pod proxy", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/pods/web-0/pr%6fxy/"}`, wantErr: "requests to the proxy subresource"},
		{name: "a pod named proxy", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/pods/proxy"}`},
		{name: "a namespace named proxy", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/proxy/pods"}`},
		{name: "pod logs", kind: "kubernetes", arguments: `{"environment_id": 2, "path": "/api/v1/namespaces/default/pods/web-0/log"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			target := &proxyTarget{kind: tt.kind, readOnly: true}

			_, err := target.buildRequest(rawArguments(t, tt.arguments), true, true)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
				// The refusal names the setting an administrator would change.
				require.ErrorContains(t, err, "A Portainer administrator can lift this by turning off ExtraProtection or enabling ExposeSecretValues in the MCP settings")
			}

			_, err = target.buildRequest(rawArguments(t, tt.arguments), true, false)
			require.NoError(t, err, "with secret values exposed nothing is refused")
		})
	}
}
