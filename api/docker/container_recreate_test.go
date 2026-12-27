package docker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	portainer "github.com/portainer/portainer/api"
	dockerclient "github.com/portainer/portainer/api/docker/client"

	"github.com/stretchr/testify/require"
)

var apiVersion = regexp.MustCompile(`^/v[\d.]+`)

// fakeDocker has one container "web" on two networks. It records the changes and
// answers those that start with fail with an error.
type fakeDocker struct {
	mu       sync.Mutex
	running  string
	fail     string
	onStop   func()
	requests []string
}

func (d *fakeDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := apiVersion.ReplaceAllString(r.URL.Path, "")
	w.Header().Set("Api-Version", "1.44")
	w.Header().Set("Content-Type", "application/json")

	if path == "/_ping" {
		return
	}

	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(`{"Id":"old","Name":"/web","State":{"Running":` + d.running + `},"Config":{"Image":"nginx:1"},"HostConfig":{},
			"NetworkSettings":{"Networks":{"net-a":{"NetworkID":"a"},"net-b":{"NetworkID":"b"}}}}`))

		return
	}

	request := r.Method + " " + path
	if name := r.URL.Query().Get("name"); name != "" {
		request += " " + strings.TrimPrefix(name, "/")
	}

	d.mu.Lock()
	d.requests = append(d.requests, request)
	d.mu.Unlock()

	if request == "POST /containers/old/stop" && d.onStop != nil {
		d.onStop()
	}

	if d.fail != "" && strings.HasPrefix(request, d.fail) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"failed on purpose"}`))

		return
	}

	if path == "/containers/create" {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"new"}`))

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func recreate(t *testing.T, ctx context.Context, docker *fakeDocker) error {
	t.Helper()

	server := httptest.NewServer(docker)
	t.Cleanup(server.Close)

	service := NewContainerService(dockerclient.NewClientFactory(nil, nil), nil)
	endpoint := &portainer.Endpoint{
		ID:   1,
		Type: portainer.DockerEnvironment,
		URL:  "tcp://" + strings.TrimPrefix(server.URL, "http://"),
	}

	_, err := service.Recreate(ctx, endpoint, "old", false, "", "")

	return err
}

func TestRecreate_FailureBringsTheOldContainerBack(t *testing.T) {
	t.Parallel()

	const (
		renamedBack = "POST /containers/old/rename web"
		started     = "POST /containers/old/start"
	)

	f := func(fail, running string, expected, unexpected []string) {
		t.Helper()

		docker := &fakeDocker{fail: fail, running: running}
		require.Error(t, recreate(t, t.Context(), docker))

		for _, request := range expected {
			require.Contains(t, docker.requests, request, fail)
		}

		for _, request := range unexpected {
			require.NotContains(t, docker.requests, request, fail)
		}
	}

	f("POST /containers/old/stop", "true", []string{started}, []string{renamedBack})
	f("POST /containers/old/rename web-old", "true", []string{started}, nil)
	f("POST /networks/a/disconnect", "true", []string{renamedBack, started}, nil)
	f("POST /networks/b/disconnect", "true", []string{renamedBack, started}, nil)
	f("POST /containers/create", "true", []string{renamedBack, "POST /networks/a/connect", "POST /networks/b/connect", started}, nil)
	f("POST /containers/new/start", "true", []string{"DELETE /containers/new", renamedBack, "POST /networks/a/connect", "POST /networks/b/connect", started}, nil)

	// It was not running before
	f("POST /containers/create", "false", []string{renamedBack}, []string{started})
}

func TestRecreate_FinishesWhenTheRequestIsCanceled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	docker := &fakeDocker{running: "true", onStop: cancel}

	require.NoError(t, recreate(t, ctx, docker))
	require.Contains(t, docker.requests, "POST /containers/new/start")
	require.Equal(t, "DELETE /containers/old", docker.requests[len(docker.requests)-1])
	require.False(t, slices.Contains(docker.requests, "POST /containers/old/start"))
}
