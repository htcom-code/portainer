package deployments

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/docker/client"
	"github.com/portainer/portainer/api/docker/imagepolicy"

	"github.com/stretchr/testify/require"
)

// deployCounter counts the deployments that reach a stack manager.
type deployCounter struct {
	images []portainer.ImageReference
	pulled int
	count  int
}

type countingCompose struct {
	portainer.ComposeStackManager
	*deployCounter
}

func (c countingCompose) Images(context.Context, *portainer.Stack) ([]portainer.ImageReference, error) {
	return c.images, nil
}

func (c countingCompose) Pull(context.Context, *portainer.Stack, *portainer.Endpoint, portainer.ComposeOptions) error {
	c.pulled++

	return nil
}

func (c countingCompose) Up(context.Context, *portainer.Stack, *portainer.Endpoint, portainer.ComposeUpOptions) error {
	c.count++

	return nil
}

type countingSwarm struct {
	portainer.SwarmStackManager
	*deployCounter
}

func (c countingSwarm) Images(*portainer.Stack) ([]portainer.ImageReference, error) {
	return c.images, nil
}

func (c countingSwarm) Deploy(context.Context, *portainer.Stack, bool, bool, *portainer.Endpoint, []portainer.Registry) error {
	c.count++

	return nil
}

func TestStackDeployer_imagePolicy(t *testing.T) {
	t.Parallel()

	// A host without images
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.44")
		if !strings.HasSuffix(r.URL.Path, "/_ping") {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	f := func(mode portainer.ImagePolicyMode, image string, allowed bool) {
		t.Helper()

		counter := &deployCounter{images: []portainer.ImageReference{{Name: image}}}
		deployer := NewStackDeployer(countingSwarm{deployCounter: counter}, countingCompose{deployCounter: counter}, nil, client.NewClientFactory(nil, nil), nil)
		endpoint := &portainer.Endpoint{ID: 1, Type: portainer.DockerEnvironment, URL: "tcp://" + strings.TrimPrefix(server.URL, "http://"),
			SecuritySettings: portainer.EndpointSecuritySettings{ImagePolicy: portainer.ImagePolicy{Mode: mode, AllowedSources: []string{"registry.example.com"}}}}
		compose := &portainer.Stack{Type: portainer.DockerComposeStack}
		swarm := &portainer.Stack{Type: portainer.DockerSwarmStack}

		check := func(err error) {
			t.Helper()

			if allowed {
				require.NoError(t, err)
			} else {
				require.NotNil(t, imagepolicy.HTTPError(err), "%v", err)
			}
		}

		check(deployer.PrecheckImages(t.Context(), compose, endpoint))
		check(deployer.PrecheckImages(t.Context(), swarm, endpoint))
		require.NoError(t, deployer.PrecheckImages(t.Context(), &portainer.Stack{Type: portainer.KubernetesStack}, endpoint))

		check(deployer.DeployComposeStack(t.Context(), compose, endpoint, nil, false, false, false))
		check(deployer.DeploySwarmStack(t.Context(), swarm, endpoint, nil, false, false))

		if allowed {
			require.Equal(t, 2, counter.count)

			return
		}

		require.Zero(t, counter.count)

		// These would start the unpacker
		check(deployer.DeployRemoteComposeStack(t.Context(), 1, compose, endpoint, nil, false, false, false))
		check(deployer.StartRemoteComposeStack(t.Context(), 1, compose, endpoint, nil))
		check(deployer.DeployRemoteSwarmStack(t.Context(), 1, swarm, endpoint, nil, false, false))
		check(deployer.StartRemoteSwarmStack(t.Context(), 1, swarm, endpoint, nil))
	}

	f("", "nginx", true)
	f(portainer.ImagePolicyWarn, "nginx", true)
	f(portainer.ImagePolicyBlock, "registry.example.com/app", true)
	f(portainer.ImagePolicyBlock, "nginx", false)
}
