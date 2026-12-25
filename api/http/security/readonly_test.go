package security

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckReadOnlyRequest(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		method  string
		target  string
		headers map[string]string
		wantErr error
	}{
		{name: "GET", method: http.MethodGet, target: "/api/stacks"},
		{name: "HEAD", method: http.MethodHead, target: "/api/stacks"},
		{name: "GET with a query", method: http.MethodGet, target: "/api/endpoints?search=a&types=1"},
		{name: "POST", method: http.MethodPost, target: "/api/stacks/1/start", wantErr: ErrReadOnlyMethod},
		{name: "PUT", method: http.MethodPut, target: "/api/settings", wantErr: ErrReadOnlyMethod},
		{name: "PATCH", method: http.MethodPatch, target: "/api/kubernetes/1/namespaces/a/deployments/b", wantErr: ErrReadOnlyMethod},
		{name: "DELETE", method: http.MethodDelete, target: "/api/users/1/tokens/1", wantErr: ErrReadOnlyMethod},
		{name: "OPTIONS", method: http.MethodOptions, target: "/api/stacks", wantErr: ErrReadOnlyMethod},
		// A read shaped as a POST is refused with the writes.
		{name: "POST that reads", method: http.MethodPost, target: "/api/gitops/repo/refs", wantErr: ErrReadOnlyMethod},
		// The MCP endpoint carries everything as POST; its API calls pass here again.
		{name: "POST to the MCP endpoint", method: http.MethodPost, target: "/api/mcp"},
		{name: "POST below the MCP endpoint", method: http.MethodPost, target: "/api/mcp/x", wantErr: ErrReadOnlyMethod},
		{name: "DELETE on the MCP endpoint", method: http.MethodDelete, target: "/api/mcp", wantErr: ErrReadOnlyMethod},

		{name: "kubeconfig", method: http.MethodGet, target: "/api/kubernetes/config", wantErr: ErrReadOnlyCredential},
		{name: "kubeconfig with a query", method: http.MethodGet, target: "/api/kubernetes/config?ids=[1]", wantErr: ErrReadOnlyCredential},
		{name: "kubeconfig, encoded", method: http.MethodGet, target: "/api/kubernetes/%63onfig", wantErr: ErrReadOnlyPath},
		{name: "kubeconfig under a base path", method: http.MethodGet, target: "/portainer/api/kubernetes/config", wantErr: ErrReadOnlyPath},
		{name: "console", method: http.MethodGet, target: "/api/websocket/exec?endpointId=1&id=abc", wantErr: ErrReadOnlySession},
		{name: "kubectl shell", method: http.MethodGet, target: "/api/websocket/kubernetes-shell?endpointId=1", wantErr: ErrReadOnlySession},
		{name: "ingress controllers", method: http.MethodGet, target: "/api/kubernetes/3/ingresscontrollers", wantErr: ErrReadOnlyWrites},
		{name: "ingress controllers of a namespace", method: http.MethodGet, target: "/api/kubernetes/3/namespaces/default/ingresscontrollers", wantErr: ErrReadOnlyWrites},
		{name: "ingresses are a read", method: http.MethodGet, target: "/api/kubernetes/3/ingresses"},

		// The Docker and Kubernetes APIs of an environment.
		{name: "docker list", method: http.MethodGet, target: "/api/endpoints/1/docker/containers/json?all=1"},
		{name: "docker logs", method: http.MethodGet, target: "/api/endpoints/1/docker/containers/abc/logs?stdout=1"},
		{name: "docker create", method: http.MethodPost, target: "/api/endpoints/1/docker/containers/create", wantErr: ErrReadOnlyMethod},
		{name: "docker exec start", method: http.MethodPost, target: "/api/endpoints/1/docker/exec/abc/start", wantErr: ErrReadOnlyMethod},
		{name: "docker attach over websocket", method: http.MethodGet, target: "/api/endpoints/1/docker/containers/abc/attach/ws?stream=1", wantErr: ErrReadOnlySession},
		{name: "docker attach over websocket, versioned", method: http.MethodGet, target: "/api/endpoints/1/docker/v1.44/containers/a/b/attach/ws", wantErr: ErrReadOnlySession},
		{name: "upgrade to tcp", method: http.MethodGet, target: "/api/endpoints/1/docker/containers/json", headers: map[string]string{"Upgrade": "tcp", "Connection": "Upgrade"}, wantErr: ErrReadOnlyUpgrade},
		{name: "connection upgrade alone", method: http.MethodGet, target: "/api/endpoints/1/docker/containers/json", headers: map[string]string{"Connection": "keep-alive, Upgrade"}, wantErr: ErrReadOnlyUpgrade},
		{name: "upgrade on any route", method: http.MethodGet, target: "/api/stacks", headers: map[string]string{"Upgrade": "websocket"}, wantErr: ErrReadOnlyUpgrade},
		{name: "kubernetes list", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/pods"},
		{name: "kubernetes pod log", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/log"},
		{name: "kubernetes exec", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/exec?command=sh", wantErr: ErrReadOnlySession},
		{name: "kubernetes exec, encoded", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/e%78ec", wantErr: ErrReadOnlyPath},
		{name: "kubernetes attach", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/attach", wantErr: ErrReadOnlySession},
		{name: "kubernetes port-forward", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/portforward", wantErr: ErrReadOnlySession},
		{name: "kubernetes pod proxy", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/proxy/admin/reset", wantErr: ErrReadOnlyRelay},
		{name: "kubernetes service proxy", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/services/b:80/proxy/", wantErr: ErrReadOnlyRelay},
		{name: "kubernetes node proxy", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/nodes/n/proxy/pods", wantErr: ErrReadOnlyRelay},
		{name: "a pod named exec", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/exec/status"},
		{name: "a namespace named proxy", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/proxy/pods"},
		// The router sends everything below the prefix to the kubeconfig handler.
		{name: "kubeconfig with a suffix", method: http.MethodGet, target: "/api/kubernetes/configx", wantErr: ErrReadOnlyCredential},
		{name: "kubeconfig with a segment", method: http.MethodGet, target: "/api/kubernetes/config/x", wantErr: ErrReadOnlyCredential},
		// The agent forms reach the same proxies.
		{name: "agent kubernetes pod proxy", method: http.MethodGet, target: "/api/endpoints/2/agent/kubernetes/api/v1/namespaces/a/pods/b/proxy/admin", wantErr: ErrReadOnlyRelay},
		{name: "agent kubernetes exec", method: http.MethodGet, target: "/api/endpoints/2/agent/kubernetes/api/v1/namespaces/a/pods/b/exec", wantErr: ErrReadOnlySession},
		{name: "agent docker attach over websocket", method: http.MethodGet, target: "/api/endpoints/1/agent/docker/containers/abc/attach/ws", wantErr: ErrReadOnlySession},
		{name: "agent host information", method: http.MethodGet, target: "/api/endpoints/1/agent/host/info"},
		{name: "azure", method: http.MethodGet, target: "/api/endpoints/1/azure/subscriptions"},
		{name: "gitlab relay", method: http.MethodGet, target: "/api/registries/proxies/gitlab/api/v4/projects", wantErr: ErrReadOnlyRelay},
		{name: "gitlab relay with a suffix", method: http.MethodGet, target: "/api/registries/proxies/gitlabx", wantErr: ErrReadOnlyRelay},
		{name: "console with a suffix", method: http.MethodGet, target: "/api/websocketx", wantErr: ErrReadOnlySession},

		// The proxy routes are prefix routes: "/dockerx/..." reaches the
		// Docker proxy when the path also contains "/docker/".
		{name: "docker with a suffix", method: http.MethodGet, target: "/api/endpoints/1/dockerx/docker/containers/json", wantErr: ErrReadOnlyPath},
		{name: "kubernetes with a suffix", method: http.MethodGet, target: "/api/endpoints/1/kubernetesx/kubernetes/api/v1/pods", wantErr: ErrReadOnlyPath},
		{name: "agent kubernetes with a suffix", method: http.MethodGet, target: "/api/endpoints/1/agent/kubernetesx/api/v1/pods", wantErr: ErrReadOnlyPath},
		// Routes of Portainer that only look like a proxy.
		{name: "docker hub limits", method: http.MethodGet, target: "/api/endpoints/1/dockerhub/2"},
		{name: "helm release named exec", method: http.MethodGet, target: "/api/endpoints/1/kubernetes/helm/exec"},
		{name: "exec in upper case", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/EXEC", wantErr: ErrReadOnlySession},

		// A path that the routers and the check could read differently.
		{name: "not below /api/", method: http.MethodGet, target: "/stacks", wantErr: ErrReadOnlyPath},
		{name: "an encoded slash", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods%2Fb/log", wantErr: ErrReadOnlyPath},
		{name: "an encoded slash, lower case", method: http.MethodGet, target: "/api/stacks%2f1", wantErr: ErrReadOnlyPath},
		{name: "an encoded backslash", method: http.MethodGet, target: "/api/stacks%5C1", wantErr: ErrReadOnlyPath},
		{name: "an encoded dot segment", method: http.MethodGet, target: "/api/stacks/%2E%2E/kubernetes/config", wantErr: ErrReadOnlyPath},
		{name: "a doubled slash", method: http.MethodGet, target: "/api//stacks", wantErr: ErrReadOnlyPath},
		{name: "a dot segment", method: http.MethodGet, target: "/api/./stacks", wantErr: ErrReadOnlyPath},
		{name: "a parent segment", method: http.MethodGet, target: "/api/x/../stacks", wantErr: ErrReadOnlyPath},
		{name: "a letter encoded", method: http.MethodGet, target: "/api/%73tacks", wantErr: ErrReadOnlyPath},
		{name: "a space, encoded as it has to be", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a%20b/pods"},
		{name: "a slash encoded twice is a name", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b%252Fexec/log"},
		{name: "absolute form", method: http.MethodGet, target: "http://portainer.example/api/kubernetes/config", wantErr: ErrReadOnlyCredential},
		{name: "POST to the MCP endpoint, a letter encoded", method: http.MethodPost, target: "/api/mc%70", wantErr: ErrReadOnlyPath},

		{name: "kubernetes create", method: http.MethodPost, target: "/api/endpoints/2/kubernetes/api/v1/namespaces", wantErr: ErrReadOnlyMethod},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := httptest.NewRequest(tt.method, tt.target, nil)
			for name, value := range tt.headers {
				r.Header.Set(name, value)
			}

			// The routers in front of the bouncer strip prefixes from
			// URL.Path; the decision must not depend on what is left there.
			r.URL.Path = "/" + strings.TrimPrefix(r.URL.Path[strings.LastIndex(r.URL.Path, "/"):], "/")

			err := CheckReadOnlyRequest(r)
			if tt.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}
		})
	}
}

// The check reads the path that was sent. When the request no longer says
// what that was, or says two things, it is refused.
func TestCheckReadOnlyRequest_inconsistentRequest(t *testing.T) {
	t.Parallel()

	t.Run("no request line", func(t *testing.T) {
		t.Parallel()

		r := httptest.NewRequest(http.MethodGet, "/api/stacks", nil)
		r.RequestURI = ""

		require.ErrorIs(t, CheckReadOnlyRequest(r), ErrReadOnlyPath)
	})

	t.Run("the path was rewritten", func(t *testing.T) {
		t.Parallel()

		r := httptest.NewRequest(http.MethodGet, "/api/stacks", nil)
		r.URL.Path = "/kubernetes/config"

		require.ErrorIs(t, CheckReadOnlyRequest(r), ErrReadOnlyPath)
	})

	t.Run("a prefix was stripped", func(t *testing.T) {
		t.Parallel()

		r := httptest.NewRequest(http.MethodGet, "/api/endpoints/1/docker/containers/json", nil)
		r.URL.Path = "/1/docker/containers/json"

		require.NoError(t, CheckReadOnlyRequest(r))
	})

	t.Run("the request of the in-process dispatcher", func(t *testing.T) {
		t.Parallel()

		// http.NewRequest leaves RequestURI empty; the dispatcher sets it
		// from the same URL.
		r, err := http.NewRequest(http.MethodGet, "/api/kubernetes/config", nil)
		require.NoError(t, err)

		require.ErrorIs(t, CheckReadOnlyRequest(r), ErrReadOnlyPath)

		r.RequestURI = r.URL.RequestURI()
		require.ErrorIs(t, CheckReadOnlyRequest(r), ErrReadOnlyCredential)
	})
}
