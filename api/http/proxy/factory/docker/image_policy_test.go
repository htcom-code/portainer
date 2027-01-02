package docker

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	dockerclient "github.com/portainer/portainer/api/docker/client"
	"github.com/portainer/portainer/api/http/security"

	"github.com/stretchr/testify/require"
)

// policyDaemon has a service that runs nginx:1, and no images. It counts what reaches it.
type policyDaemon struct {
	mu     sync.Mutex
	posts  []string
	bodies []string
}

var versionPrefix = regexp.MustCompile(`^/v1\.\d+`)

func (d *policyDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := versionPrefix.ReplaceAllString(r.URL.Path, "")
	w.Header().Set("Api-Version", "1.44")
	w.Header().Set("Content-Type", "application/json")

	switch {
	case path == "/_ping":
	case r.Method == http.MethodGet && path == "/services/web":
		_, _ = io.WriteString(w, `{"ID":"web","Spec":{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:1"}}},
			"PreviousSpec":{"TaskTemplate":{"ContainerSpec":{"Image":"nginx:0"}}}}`)
	case r.Method == http.MethodPost:
		body, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		d.posts = append(d.posts, path)
		d.bodies = append(d.bodies, string(body))
		d.mu.Unlock()
		_, _ = io.WriteString(w, `{}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"not found"}`)
	}
}

func newPolicyTransport(t *testing.T, mode portainer.ImagePolicyMode) (*Transport, *policyDaemon) {
	t.Helper()

	daemon := &policyDaemon{}
	server := httptest.NewServer(daemon)
	t.Cleanup(server.Close)

	_, store := datastore.MustNewTestStore(t, true, false)
	require.NoError(t, store.User().Create(&portainer.User{ID: 1, Username: "admin", Role: portainer.AdministratorRole}))

	endpoint := &portainer.Endpoint{ID: 1, Type: portainer.DockerEnvironment, URL: "tcp://" + strings.TrimPrefix(server.URL, "http://"),
		SecuritySettings: portainer.EndpointSecuritySettings{ImagePolicy: portainer.ImagePolicy{Mode: mode, AllowedSources: []string{"registry.example.com/team"}}}}
	require.NoError(t, store.Endpoint().Create(endpoint))

	return &Transport{
		endpoint:            &portainer.Endpoint{ID: 1, Type: endpoint.Type, URL: endpoint.URL},
		dataStore:           store,
		dockerClientFactory: dockerclient.NewClientFactory(nil, nil),
		HTTPTransport:       &http.Transport{},
	}, daemon
}

func proxyAsAdmin(t *testing.T, transport *Transport, path, body string) (int, string) {
	t.Helper()

	request := httptest.NewRequest(http.MethodPost, strings.Replace(transport.endpoint.URL, "tcp://", "http://", 1)+path, strings.NewReader(body))
	request.RequestURI = ""
	request = request.WithContext(security.StoreTokenData(request, &portainer.TokenData{ID: 1, Username: "admin", Role: portainer.AdministratorRole}))

	response, err := transport.ProxyDockerRequest(request)
	require.NoError(t, err)

	defer func() { _ = response.Body.Close() }()

	content, err := io.ReadAll(response.Body)
	require.NoError(t, err)

	return response.StatusCode, string(content)
}

func TestImagePolicy_block(t *testing.T) {
	t.Parallel()

	transport, daemon := newPolicyTransport(t, portainer.ImagePolicyBlock)

	f := func(path, body string, allowed bool) {
		t.Helper()

		before := len(daemon.posts)
		status, content := proxyAsAdmin(t, transport, path, body)

		if allowed {
			require.Equal(t, http.StatusOK, status, content)
			require.Len(t, daemon.posts, before+1, path)
			require.Equal(t, body, daemon.bodies[before], "the body is passed on")

			return
		}

		require.Equal(t, http.StatusForbidden, status, path+" "+body)
		require.Contains(t, content, "Allowed image sources: registry.example.com/team")
		require.Len(t, daemon.posts, before, path)
	}

	service := func(image string) string {
		return `{"Name":"web","TaskTemplate":{"ContainerSpec":{"Image":"` + image + `"}}}`
	}

	f("/containers/create?name=web", `{"Image":"registry.example.com/team/app:1"}`, true)
	f("/containers/create", `{"Image":"nginx"}`, false)
	f("/v1.41/containers/create", `{"Image":"nginx"}`, false)

	// Docker ignores the case of the keys, and the last one counts
	f("/containers/create", `{"image":"nginx"}`, false)
	f("/containers/create", `{"Image":"registry.example.com/team/app","image":"nginx"}`, false)
	f("/containers/create", `{"image":"registry.example.com/team/app","Image":"nginx"}`, false)

	// Other ways to the same operation
	f("/v2/containers/create", `{"Image":"nginx"}`, false)
	f("/v1/containers/create", `{"Image":"nginx"}`, false)
	f("/v5.0.0/libpod/containers/create", `{"image":"nginx"}`, false)
	f("/libpod/containers/create", `{"image":"nginx"}`, false)
	f("/libpod/pods/create", `{"infra_image":"nginx"}`, false)
	f("/libpod/play/kube", `kind: Pod`, false)
	f("/libpod/kube/play", `kind: Pod`, false)
	f("/x/../containers//create/", `{"Image":"nginx"}`, false)

	f("/services/create", service("registry.example.com/team/app"), true)
	f("/services/create", service("nginx"), false)
	f("/services/create", `{"TaskTemplate":{"Runtime":"plugin","PluginSpec":{"Remote":"evil/plugin"}}}`, false)
	f("/services/web/update?version=1", service("nginx:2"), false)
	f("/services/web/update?version=1", service("registry.example.com/team/app"), true)

	// Such as scaling to zero
	f("/services/web/update?version=1", service("nginx:1"), true)
	f("/services/web/update?version=1", `{"TaskTemplate":{"ForceUpdate":1,"ContainerSpec":{"Image":"nginx:1"}}}`, false)
	f("/services/web/update?version=1&rollback=previous", service("nginx:1"), false)

	// An existing container
	f("/containers/web/start", ``, true)
	f("/containers/web/restart", ``, true)
}

func TestImagePolicy_warnAndOff(t *testing.T) {
	t.Parallel()

	for _, mode := range []portainer.ImagePolicyMode{"", portainer.ImagePolicyOff, portainer.ImagePolicyWarn} {
		transport, daemon := newPolicyTransport(t, mode)

		status, _ := proxyAsAdmin(t, transport, "/containers/create", `{"Image":"nginx"}`)
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, []string{"/containers/create"}, daemon.posts)
	}
}
