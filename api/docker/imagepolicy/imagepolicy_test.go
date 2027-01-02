package imagepolicy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"

	"github.com/docker/docker/client"
	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/require"
)

const (
	registry = "192.168.0.8:5000"
	idA      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digest   = "@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestNormalize(t *testing.T) {
	t.Parallel()

	f := func(source, expected string) {
		t.Helper()

		policy, err := Normalize(portainer.ImagePolicy{Mode: portainer.ImagePolicyWarn, AllowedSources: []string{source}})
		if expected == "" {
			require.Error(t, err, source)

			return
		}

		require.NoError(t, err, source)
		require.Equal(t, []string{expected}, policy.AllowedSources)
	}

	f(" 192.168.0.8:5000/nz-private/ ", "192.168.0.8:5000/nz-private")
	f("Registry.Example.COM", "registry.example.com")
	f("localhost/team", "localhost/team")
	f("index.docker.io/library", "docker.io/library")
	f("registry.example.com/team/app", "registry.example.com/team/app")

	f("nginx", "")
	f("library/nginx", "")
	f("https://registry.example.com", "")
	f("registry.example.com/team:1", "")
	f("registry.example.com/team"+digest, "")
	f("registry.example.com/Team", "")
	f("registry.example.com/*", "")
	f("registry.example.com/../team", "")
	f("/team", "")
}

func TestNormalize_mode(t *testing.T) {
	t.Parallel()

	policy, err := Normalize(portainer.ImagePolicy{})
	require.NoError(t, err)
	require.Equal(t, portainer.ImagePolicy{Mode: portainer.ImagePolicyOff, AllowedSources: []string{}}, policy)

	policy, err = Normalize(portainer.ImagePolicy{Mode: portainer.ImagePolicyOff, AllowedSources: []string{"a.b", "", "A.b/"}})
	require.NoError(t, err)
	require.Equal(t, []string{"a.b"}, policy.AllowedSources, "the list is kept while the policy is off")

	_, err = Normalize(portainer.ImagePolicy{Mode: portainer.ImagePolicyBlock, AllowedSources: []string{" "}})
	require.Error(t, err)

	_, err = Normalize(portainer.ImagePolicy{Mode: "deny", AllowedSources: []string{"a.b"}})
	require.Error(t, err)
}

func TestCheckName(t *testing.T) {
	t.Parallel()

	f := func(source, image string, allowed bool) {
		t.Helper()
		require.Equal(t, allowed, checkName(image, []string{source}) == "", "%s with %s", image, source)
	}

	f(registry+"/nz-private", registry+"/nz-private/app:1", true)
	f(registry+"/nz-private", registry+"/nz-private/team/app"+digest, true)
	f(registry+"/nz-private", registry+"/nz-private/app:1"+digest, true)
	f(registry+"/nz-private", registry+"/nz-private", true)
	f(registry, registry+"/anything", true)

	// The prefix ends at a part of the path
	f(registry+"/nz-private", registry+"/nz-private-evil/app", false)
	f(registry+"/nz-private", registry+"/other/nz-private/app", false)
	f(registry+"/nz-private", "192.168.0.8:50001/nz-private/app", false)
	f(registry+"/nz-private", "192.168.0.8/nz-private/app", false)
	f(registry, registry+".evil.com/app", false)
	f("registry.example.com", "registry.example.com.evil.com/app", false)
	f("registry.example.com", "evil.com/registry.example.com/app", false)
	f(registry+"/nz-private", registry+"/nz-private/../evil/app", false)

	f("registry.example.com", "REGISTRY.example.com/app", true)

	// Docker Hub
	f("docker.io/library", "nginx", true)
	f("docker.io/library", "nginx:1.28-alpine", true)
	f("docker.io/library", "library/nginx", true)
	f("docker.io/library", "docker.io/nginx", true)
	f("docker.io/library", "index.docker.io/library/nginx", true)
	f("docker.io/library", "portainer/agent", false)
	f("docker.io/portainer", "portainer/agent:2", true)
	f("docker.io", "portainer/agent", true)
	f("docker.io/library", "ghcr.io/library/nginx", false)
	f(registry, "nginx", false)

	// Not names
	f("docker.io", "sha256:"+idA, false)
	f("docker.io", idA, false)
	f("docker.io", "", false)
	f("docker.io", "UPPER/case", false)
}

// fakeHost has one image that is found by each of the references.
type fakeHost struct {
	references   []string
	tags         []string
	digests      []string
	containerd   bool
	fail         bool
	inRegistry   bool
	distribution []string
}

func (h *fakeHost) host(t *testing.T) *Host {
	t.Helper()

	version := regexp.MustCompile(`^/v[\d.]+`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.44")
		w.Header().Set("Content-Type", "application/json")

		path := version.ReplaceAllString(r.URL.Path, "")
		image := strings.TrimSuffix(strings.TrimPrefix(path, "/images/"), "/json")

		switch {
		case path == "/_ping":
		case h.fail:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"broken"}`))
		case path == "/info":
			driver := [][2]string{{"Backing Filesystem", "extfs"}}
			if h.containerd {
				driver = [][2]string{{"driver-type", "io.containerd.snapshotter.v1"}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"DriverStatus": driver})
		case strings.HasPrefix(path, "/distribution/"):
			h.distribution = append(h.distribution, strings.TrimSuffix(strings.TrimPrefix(path, "/distribution/"), "/json"))
			if !h.inRegistry {
				w.WriteHeader(http.StatusNotFound)
			}
			_, _ = w.Write([]byte(`{}`))
		case strings.HasPrefix(path, "/images/") && slices.Contains(h.references, image):
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": "sha256:" + idA, "RepoTags": h.tags, "RepoDigests": h.digests})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"no such image"}`))
		}
	}))
	t.Cleanup(server.Close)

	cli, err := client.NewClientWithOpts(client.WithHost("tcp://"+strings.TrimPrefix(server.URL, "http://")), client.WithVersion("1.44"))
	require.NoError(t, err)

	return NewHost(cli, nil)
}

func TestHostCheck(t *testing.T) {
	t.Parallel()

	const app = registry + "/nz-private/app"

	sources := []string{registry + "/nz-private"}

	f := func(host *fakeHost, image, expected string) {
		t.Helper()
		require.Equal(t, expected, host.host(t).check(t.Context(), image, sources))
	}

	// Not on the host: it will be pulled
	f(&fakeHost{}, app+":1", "")
	f(&fakeHost{}, "nginx", reasonSource)
	f(&fakeHost{}, "sha256:"+idA, reasonID)

	pulled := &fakeHost{references: []string{app + ":1", "sha256:" + idA, idA, "aaaaaaaaaaaa"}, tags: []string{app + ":1"}, digests: []string{app + digest}}
	f(pulled, app+":1", "")
	f(pulled, "sha256:"+idA, "")
	f(pulled, idA, "")
	f(pulled, "aaaaaaaaaaaa", "")

	// Built, loaded, imported or committed with an allowed name
	f(&fakeHost{references: []string{app + ":1"}, tags: []string{app + ":1"}}, app+":1", reasonLocal)
	// Pulled from elsewhere and tagged
	f(&fakeHost{references: []string{app + ":1"}, tags: []string{app + ":1", "nginx:1"}, digests: []string{"nginx" + digest}}, app+":1", reasonLocal)
	f(&fakeHost{references: []string{"sha256:" + idA}, tags: []string{"nginx:1"}, digests: []string{"nginx" + digest}}, "sha256:"+idA, reasonLocal)
	// The name counts as well, because the next pull goes there
	f(&fakeHost{references: []string{"nginx:1"}, tags: []string{"nginx:1", app + ":1"}, digests: []string{"nginx" + digest, app + digest}}, "nginx:1", reasonSource)
	// A name that looks like an ID
	f(&fakeHost{references: []string{"aaaa"}, tags: []string{"aaaa:latest"}, digests: []string{app + digest}}, "aaaa", reasonSource)

	require.Contains(t, (&fakeHost{fail: true}).host(t).check(t.Context(), app, sources), "broken")
}

func TestHostCheck_containerdStore(t *testing.T) {
	t.Parallel()

	const app = registry + "/nz-private/app"

	host := &fakeHost{containerd: true, references: []string{app + ":1"}, tags: []string{app + ":1"}, digests: []string{app + digest}}
	require.Equal(t, reasonUnverified, host.host(t).check(t.Context(), app+":1", []string{registry}), "every tag has a digest here")
	require.Equal(t, []string{app + digest}, host.distribution)

	host.inRegistry = true
	require.Empty(t, host.host(t).check(t.Context(), app+":1", []string{registry}))
}

func TestEnforce(t *testing.T) {
	t.Parallel()

	endpoint := func(mode portainer.ImagePolicyMode) *portainer.Endpoint {
		return &portainer.Endpoint{SecuritySettings: portainer.EndpointSecuritySettings{
			ImagePolicy: portainer.ImagePolicy{Mode: mode, AllowedSources: []string{registry, "docker.io/library"}},
		}}
	}

	images := []portainer.ImageReference{{Name: "nginx"}, {Name: "ghcr.io/a/b:1"}, {Name: "nginx:2", Built: true}}

	for _, enforce := range []func(context.Context, *portainer.Endpoint, []portainer.ImageReference) error{
		Precheck,
		func(ctx context.Context, endpoint *portainer.Endpoint, images []portainer.ImageReference) error {
			return Enforce(ctx, endpoint, images, nil)
		},
	} {
		require.NoError(t, enforce(t.Context(), &portainer.Endpoint{}, images))
		require.NoError(t, enforce(t.Context(), endpoint(portainer.ImagePolicyOff), images))
		require.NoError(t, enforce(t.Context(), endpoint(portainer.ImagePolicyWarn), images))
		require.NoError(t, enforce(t.Context(), endpoint(portainer.ImagePolicyBlock), images[:1]))

		err := enforce(t.Context(), endpoint(portainer.ImagePolicyBlock), images)
		require.EqualError(t, err, "The image policy of this environment does not allow ghcr.io/a/b:1 (its source is not allowed), "+
			"nginx:2 (it is built and not pulled). Allowed image sources: 192.168.0.8:5000, docker.io/library")
		require.Equal(t, http.StatusForbidden, HTTPError(err).StatusCode)
	}

	require.Nil(t, HTTPError(http.ErrBodyNotAllowed))
}
