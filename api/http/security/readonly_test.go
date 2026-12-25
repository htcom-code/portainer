package security

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/portainer/portainer/api/docs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// getRoute says what a GET route of the API does, for a read-only API key.
type getRoute struct {
	// refused is why a read-only key may not call it; nil for a read.
	refused error
	// why explains a refusal, or a read that is less obvious than it looks.
	why string
}

// getRoutes classifies every GET route of the API specification. A route that
// is added to the API has to be added here, with a decision: does it only
// read? TestReadOnly_everyGETRouteIsClassified fails until it is.
var getRoutes = map[string]getRoute{
	"/auth/oauth/login":                                                       {},
	"/custom_templates":                                                       {},
	"/custom_templates/{id}":                                                  {},
	"/custom_templates/{id}/file":                                             {},
	"/docker/{environmentId}/containers/{containerId}/gpus":                   {},
	"/docker/{environmentId}/dashboard":                                       {},
	"/docker/{environmentId}/images":                                          {},
	"/edge_groups":                                                            {},
	"/edge_groups/{id}":                                                       {},
	"/edge_jobs":                                                              {},
	"/edge_jobs/{id}":                                                         {},
	"/edge_jobs/{id}/file":                                                    {},
	"/edge_jobs/{id}/tasks":                                                   {},
	"/edge_jobs/{id}/tasks/{taskID}/logs":                                     {},
	"/edge_stacks":                                                            {},
	"/edge_stacks/{id}":                                                       {},
	"/edge_stacks/{id}/file":                                                  {},
	"/endpoint_groups":                                                        {},
	"/endpoint_groups/{id}":                                                   {},
	"/endpoints":                                                              {why: "records the edge heartbeat in the response only"},
	"/endpoints/summary":                                                      {},
	"/endpoints/{id}":                                                         {why: "stores the one-time detection of metrics and storage support of a Kubernetes environment: bookkeeping, not configuration"},
	"/endpoints/{id}/dockerhub/{registryId}":                                  {},
	"/endpoints/{id}/edge/stacks/{stackId}":                                   {},
	"/endpoints/{id}/edge/status":                                             {},
	"/endpoints/{id}/kubernetes/helm":                                         {},
	"/endpoints/{id}/kubernetes/helm/{release}":                               {},
	"/endpoints/{id}/kubernetes/helm/{release}/history":                       {},
	"/endpoints/{id}/registries":                                              {},
	"/gitops/sources":                                                         {},
	"/gitops/sources/summary":                                                 {},
	"/gitops/sources/{id}":                                                    {},
	"/gitops/sources/{id}/workflows":                                          {},
	"/gitops/workflows":                                                       {},
	"/gitops/workflows/summary":                                               {},
	"/gitops/workflows/{id}":                                                  {},
	"/kubernetes/config":                                                      {refused: ErrReadOnlyCredential, why: "returns a kubeconfig with a token that is accepted for every method and does not expire by default"},
	"/kubernetes/{id}/applications":                                           {},
	"/kubernetes/{id}/applications/count":                                     {},
	"/kubernetes/{id}/clusterrolebindings":                                    {},
	"/kubernetes/{id}/clusterroles":                                           {},
	"/kubernetes/{id}/configmaps":                                             {},
	"/kubernetes/{id}/configmaps/count":                                       {},
	"/kubernetes/{id}/cron_jobs":                                              {},
	"/kubernetes/{id}/dashboard":                                              {},
	"/kubernetes/{id}/deployments":                                            {},
	"/kubernetes/{id}/describe":                                               {},
	"/kubernetes/{id}/events":                                                 {},
	"/kubernetes/{id}/ingressclasses":                                         {},
	"/kubernetes/{id}/ingresscontrollers":                                     {refused: ErrReadOnlyWrites, why: "reconciles and stores the ingress classes the environment allows"},
	"/kubernetes/{id}/ingresses":                                              {},
	"/kubernetes/{id}/ingresses/count":                                        {},
	"/kubernetes/{id}/jobs":                                                   {},
	"/kubernetes/{id}/max_resource_limits":                                    {},
	"/kubernetes/{id}/metrics/applications_resources":                         {},
	"/kubernetes/{id}/metrics/nodes":                                          {},
	"/kubernetes/{id}/metrics/nodes/{name}":                                   {},
	"/kubernetes/{id}/metrics/pods/namespace/{namespace}":                     {},
	"/kubernetes/{id}/metrics/pods/{namespace}/{name}":                        {},
	"/kubernetes/{id}/namespaces":                                             {},
	"/kubernetes/{id}/namespaces/count":                                       {},
	"/kubernetes/{id}/namespaces/{namespace}":                                 {},
	"/kubernetes/{id}/namespaces/{namespace}/configmaps/{configmap}":          {},
	"/kubernetes/{id}/namespaces/{namespace}/deployments":                     {},
	"/kubernetes/{id}/namespaces/{namespace}/deployments/{name}":              {},
	"/kubernetes/{id}/namespaces/{namespace}/events":                          {},
	"/kubernetes/{id}/namespaces/{namespace}/ingresscontrollers":              {refused: ErrReadOnlyWrites, why: "reconciles and stores the ingress classes the namespace allows"},
	"/kubernetes/{id}/namespaces/{namespace}/ingresses":                       {},
	"/kubernetes/{id}/namespaces/{namespace}/ingresses/{ingress}":             {},
	"/kubernetes/{id}/namespaces/{namespace}/persistent_volume_claims":        {},
	"/kubernetes/{id}/namespaces/{namespace}/persistent_volume_claims/{name}": {},
	"/kubernetes/{id}/namespaces/{namespace}/pods":                            {},
	"/kubernetes/{id}/namespaces/{namespace}/pods/{name}/log":                 {},
	"/kubernetes/{id}/namespaces/{namespace}/replicasets":                     {},
	"/kubernetes/{id}/namespaces/{namespace}/resource_quotas":                 {},
	"/kubernetes/{id}/namespaces/{namespace}/secrets/{secret}":                {},
	"/kubernetes/{id}/namespaces/{namespace}/service_accounts/{name}":         {},
	"/kubernetes/{id}/namespaces/{namespace}/services":                        {},
	"/kubernetes/{id}/namespaces/{namespace}/volumes":                         {},
	"/kubernetes/{id}/nodes":                                                  {},
	"/kubernetes/{id}/nodes_limits":                                           {},
	"/kubernetes/{id}/persistent_volume_claims":                               {},
	"/kubernetes/{id}/persistent_volumes":                                     {},
	"/kubernetes/{id}/persistent_volumes/{name}":                              {},
	"/kubernetes/{id}/pods":                                                   {},
	"/kubernetes/{id}/rbac_enabled":                                           {},
	"/kubernetes/{id}/rolebindings":                                           {},
	"/kubernetes/{id}/roles":                                                  {},
	"/kubernetes/{id}/secrets":                                                {},
	"/kubernetes/{id}/secrets/count":                                          {},
	"/kubernetes/{id}/serviceaccounts":                                        {},
	"/kubernetes/{id}/services":                                               {},
	"/kubernetes/{id}/services/count":                                         {},
	"/kubernetes/{id}/storage_classes":                                        {},
	"/kubernetes/{id}/storage_classes/{name}":                                 {},
	"/kubernetes/{id}/version":                                                {},
	"/kubernetes/{id}/volumes":                                                {},
	"/kubernetes/{id}/volumes/count":                                          {},
	"/kubernetes/{id}/volumes/{namespace}/{volume}":                           {},
	"/motd":                         {},
	"/registries":                   {},
	"/registries/{id}":              {},
	"/roles":                        {},
	"/settings":                     {},
	"/settings/public":              {},
	"/ssl":                          {},
	"/stacks":                       {},
	"/stacks/{id}":                  {},
	"/stacks/{id}/file":             {},
	"/status":                       {},
	"/system/info":                  {},
	"/system/nodes":                 {},
	"/system/status":                {},
	"/system/version":               {},
	"/tags":                         {},
	"/team_memberships":             {},
	"/teams":                        {},
	"/teams/{id}":                   {},
	"/teams/{id}/memberships":       {},
	"/templates":                    {},
	"/templates/helm":               {why: "makes the server fetch the given Helm repository"},
	"/templates/helm/{command}":     {why: "makes the server fetch the given Helm repository"},
	"/users":                        {},
	"/users/admin/check":            {},
	"/users/me":                     {},
	"/users/{id}":                   {},
	"/users/{id}/effective-access":  {},
	"/users/{id}/helm/repositories": {},
	"/users/{id}/memberships":       {},
	"/users/{id}/tokens":            {},
	"/webhooks":                     {},
	"/websocket/attach":             {refused: ErrReadOnlySession, why: "attaches to a container"},
	"/websocket/exec":               {refused: ErrReadOnlySession, why: "runs a command in a container"},
	"/websocket/kubernetes-shell":   {refused: ErrReadOnlySession, why: "starts a kubectl shell with the caller's access"},
	"/websocket/pod":                {refused: ErrReadOnlySession, why: "runs a command in a pod"},
}

func specGETPaths(t *testing.T) []string {
	t.Helper()

	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}

	require.NoError(t, yaml.Unmarshal(docs.OpenAPI, &spec))

	var paths []string

	for path, operations := range spec.Paths {
		if _, ok := operations["get"]; ok {
			paths = append(paths, path)
		}
	}

	require.Greater(t, len(paths), 100)

	return paths
}

var pathParameter = regexp.MustCompile(`\{[^}]+\}`)

func TestReadOnly_everyGETRouteIsClassified(t *testing.T) {
	t.Parallel()

	inSpec := map[string]bool{}

	for _, path := range specGETPaths(t) {
		inSpec[path] = true

		route, classified := getRoutes[path]
		if !assert.True(t, classified, "GET %s is not classified: add it to getRoutes and decide whether a read-only API key may call it", path) {
			continue
		}

		// The decision in the table is the decision the bouncer makes.
		r := httptest.NewRequest(http.MethodGet, "/api"+pathParameter.ReplaceAllString(path, "1"), nil)
		err := CheckReadOnlyRequest(r)

		if route.refused == nil {
			require.NoError(t, err, path)
		} else {
			require.ErrorIs(t, err, route.refused, path)
			assert.NotEmpty(t, route.why, "%s: say why it is refused", path)
		}
	}

	for path := range getRoutes {
		assert.True(t, inSpec[path], "%s is classified but no longer a GET route of the API", path)
	}
}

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
		{name: "kubeconfig, encoded", method: http.MethodGet, target: "/api/kubernetes/%63onfig", wantErr: ErrReadOnlyCredential},
		{name: "kubeconfig under a base path", method: http.MethodGet, target: "/portainer/api/kubernetes/config", wantErr: ErrReadOnlyCredential},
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
		{name: "kubernetes exec, encoded", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/e%78ec", wantErr: ErrReadOnlySession},
		{name: "kubernetes attach", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/attach", wantErr: ErrReadOnlySession},
		{name: "kubernetes port-forward", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/portforward", wantErr: ErrReadOnlySession},
		{name: "kubernetes pod proxy", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/b/proxy/admin/reset", wantErr: ErrReadOnlyRelay},
		{name: "kubernetes service proxy", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/services/b:80/proxy/", wantErr: ErrReadOnlyRelay},
		{name: "kubernetes node proxy", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/nodes/n/proxy/pods", wantErr: ErrReadOnlyRelay},
		{name: "a pod named exec", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/a/pods/exec/status"},
		{name: "a namespace named proxy", method: http.MethodGet, target: "/api/endpoints/2/kubernetes/api/v1/namespaces/proxy/pods"},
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
