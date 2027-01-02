package webhooks

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/docker"
	dockerclient "github.com/portainer/portainer/api/docker/client"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/testhelpers"

	"github.com/docker/docker/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	oldID   = strings.Repeat("1", 64)
	newID   = strings.Repeat("2", 64)
	otherID = strings.Repeat("3", 64)
)

// fakeDaemon has the container "web". When it is recreated, it gets newID.
type fakeDaemon struct {
	mu         sync.Mutex
	autoRemove bool
	pullStatus int
	pulling    chan struct{}
	release    chan struct{}
	changes    []string
	image      string
}

func (d *fakeDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Api-Version", "1.44")
	w.Header().Set("Content-Type", "application/json")
	_, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")

	if r.Method == http.MethodPost && path == "images/create" && d.pulling != nil {
		d.pulling <- struct{}{}
		<-d.release
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		d.changes = append(d.changes, r.Method+" "+path)
	}

	switch {
	case strings.HasSuffix(r.URL.Path, "/_ping"):
	case path == "images/create":
		d.image = r.URL.Query().Get("fromImage") + ":" + r.URL.Query().Get("tag")
		w.WriteHeader(d.pullStatus)
		_, _ = io.WriteString(w, `{}`)
	case path == "containers/create":
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"`+newID+`"}`)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "containers/"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "containers/"), "/json")
		if id == "web" {
			id = oldID
		}
		if !slices.Contains([]string{oldID, newID, otherID}, id) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"no such container"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id": id, "Name": "/web", "State": map[string]any{"Running": true},
			"Config":          map[string]any{"Image": "nginx:1"},
			"HostConfig":      map[string]any{"AutoRemove": d.autoRemove},
			"NetworkSettings": map[string]any{"Networks": map[string]any{}},
		})
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func newContainerHandler(t *testing.T) (*Handler, *fakeDaemon) {
	t.Helper()

	daemon := &fakeDaemon{pullStatus: http.StatusOK}
	server := httptest.NewServer(daemon)
	t.Cleanup(server.Close)

	_, store := datastore.MustNewTestStore(t, true, false)
	require.NoError(t, store.Endpoint().Create(&portainer.Endpoint{ID: 1, Type: portainer.DockerEnvironment, URL: "tcp://" + strings.TrimPrefix(server.URL, "http://")}))

	h := NewHandler(testhelpers.NewTestRequestBouncer())
	h.DataStore = store
	h.DockerClientFactory = dockerclient.NewClientFactory(nil, nil)
	h.ContainerService = docker.NewContainerService(h.DockerClientFactory, store)

	return h, daemon
}

func call(h *Handler, admin bool, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	h.ServeHTTP(w, r.WithContext(security.StoreRestrictedRequestContext(r, &security.RestrictedRequestContext{IsAdmin: admin})))

	return w
}

func createContainerWebhook(t *testing.T, h *Handler) portainer.Webhook {
	t.Helper()

	w := call(h, true, http.MethodPost, "/webhooks", `{"ResourceID":"web","EndpointID":1,"WebhookType":2}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var webhook portainer.Webhook
	require.NoError(t, json.NewDecoder(w.Body).Decode(&webhook))

	return webhook
}

func TestContainerWebhook_recreatesTheContainer(t *testing.T) {
	t.Parallel()
	h, daemon := newContainerHandler(t)

	webhook := createContainerWebhook(t, h)
	assert.Equal(t, oldID, webhook.ResourceID, "a name is replaced by the ID")

	w := call(h, false, http.MethodPost, "/webhooks/"+webhook.Token+"?tag=2", "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	assert.Equal(t, "docker.io/library/nginx:2", daemon.image)
	assert.Contains(t, daemon.changes, "POST containers/create")
	assert.Contains(t, daemon.changes, "DELETE containers/"+oldID)

	moved, err := h.DataStore.Webhook().WebhookByToken(webhook.Token)
	require.NoError(t, err)
	assert.Equal(t, newID, moved.ResourceID, "the same address works again")
}

func TestContainerWebhook_failedPullChangesNothing(t *testing.T) {
	t.Parallel()
	h, daemon := newContainerHandler(t)
	webhook := createContainerWebhook(t, h)
	daemon.pullStatus = http.StatusInternalServerError

	w := call(h, false, http.MethodPost, "/webhooks/"+webhook.Token, "")
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, []string{"POST images/create"}, daemon.changes)

	w = call(h, false, http.MethodPost, "/webhooks/"+webhook.Token+"?tag=a/b", "")
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Len(t, daemon.changes, 1, "an invalid tag is not even pulled")
}

func TestContainerWebhook_onlyOneCallAtATime(t *testing.T) {
	t.Parallel()
	h, daemon := newContainerHandler(t)
	webhook := createContainerWebhook(t, h)
	daemon.pulling, daemon.release = make(chan struct{}), make(chan struct{})

	first := make(chan int)
	go func() { first <- call(h, false, http.MethodPost, "/webhooks/"+webhook.Token, "").Code }()
	<-daemon.pulling

	assert.Equal(t, http.StatusConflict, call(h, false, http.MethodPost, "/webhooks/"+webhook.Token, "").Code)

	close(daemon.release)
	assert.Equal(t, http.StatusNoContent, <-first)
}

func TestContainerWebhook_refusals(t *testing.T) {
	t.Parallel()
	h, daemon := newContainerHandler(t)

	assert.Equal(t, http.StatusForbidden, call(h, false, http.MethodPost, "/webhooks", `{"ResourceID":"web","EndpointID":1,"WebhookType":2}`).Code)
	assert.Equal(t, http.StatusNotFound, call(h, true, http.MethodPost, "/webhooks", `{"ResourceID":"gone","EndpointID":1,"WebhookType":2}`).Code)

	webhook := createContainerWebhook(t, h)

	daemon.autoRemove = true
	assert.Equal(t, http.StatusBadRequest, call(h, false, http.MethodPost, "/webhooks/"+webhook.Token, "").Code)
	assert.Empty(t, daemon.changes)
}

func TestCheckRecreatable(t *testing.T) {
	t.Parallel()

	inspect := &container.InspectResponse{ContainerJSONBase: &container.ContainerJSONBase{ID: oldID, HostConfig: &container.HostConfig{}}, Config: &container.Config{}}
	require.NoError(t, checkRecreatable(inspect, "server"))
	require.NoError(t, checkRecreatable(inspect, ""))
	require.Error(t, checkRecreatable(inspect, oldID[:12]), "Portainer itself")

	inspect.Config.Labels = map[string]string{"com.docker.swarm.service.id": "x"}
	require.Error(t, checkRecreatable(inspect, "server"))
}

func TestWebhookUpdate_movesToAnotherContainer(t *testing.T) {
	t.Parallel()
	h, _ := newContainerHandler(t)
	webhook := createContainerWebhook(t, h)

	w := call(h, true, http.MethodPut, "/webhooks/1", `{"ResourceID":"`+otherID+`"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	moved, err := h.DataStore.Webhook().WebhookByToken(webhook.Token)
	require.NoError(t, err)
	assert.Equal(t, otherID, moved.ResourceID)

	require.NoError(t, h.DataStore.Webhook().Create(&portainer.Webhook{Token: "service", ResourceID: "s", EndpointID: 1, WebhookType: portainer.ServiceWebhook}))
	assert.Equal(t, http.StatusBadRequest, call(h, true, http.MethodPut, "/webhooks/2", `{"ResourceID":"`+otherID+`"}`).Code)
}

func TestContainerWebhook_imagePolicy(t *testing.T) {
	t.Parallel()
	h, daemon := newContainerHandler(t)
	webhook := createContainerWebhook(t, h)

	setPolicy := func(mode portainer.ImagePolicyMode) {
		t.Helper()

		require.NoError(t, h.DataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
			endpoint, err := tx.Endpoint().Endpoint(1)
			if err != nil {
				return err
			}

			endpoint.SecuritySettings.ImagePolicy = portainer.ImagePolicy{Mode: mode, AllowedSources: []string{"registry.example.com"}}

			return tx.Endpoint().UpdateEndpoint(1, endpoint)
		}))
	}

	setPolicy(portainer.ImagePolicyBlock)
	w := call(h, false, http.MethodPost, "/webhooks/"+webhook.Token, "")
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), "registry.example.com", "the caller may be anybody with the URL")
	assert.Equal(t, []string{"POST images/create"}, daemon.changes, "the container goes on")

	setPolicy(portainer.ImagePolicyWarn)
	w = call(h, false, http.MethodPost, "/webhooks/"+webhook.Token, "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
}

func TestServiceWebhook_imagePolicy(t *testing.T) {
	t.Parallel()

	updated := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.44")
		if strings.HasSuffix(r.URL.Path, "/update") {
			updated++
		}
		_, _ = io.WriteString(w, `{"ID":"s","Spec":{"Name":"web","TaskTemplate":{"ContainerSpec":{"Image":"nginx:1"}}}}`)
	}))
	t.Cleanup(server.Close)

	_, store := datastore.MustNewTestStore(t, true, false)
	h := NewHandler(testhelpers.NewTestRequestBouncer())
	h.DataStore = store
	h.DockerClientFactory = dockerclient.NewClientFactory(nil, nil)

	for i, mode := range []portainer.ImagePolicyMode{portainer.ImagePolicyWarn, portainer.ImagePolicyBlock} {
		id := portainer.EndpointID(i + 1)
		require.NoError(t, store.Endpoint().Create(&portainer.Endpoint{ID: id, Type: portainer.DockerEnvironment, URL: "tcp://" + strings.TrimPrefix(server.URL, "http://"),
			SecuritySettings: portainer.EndpointSecuritySettings{ImagePolicy: portainer.ImagePolicy{Mode: mode, AllowedSources: []string{"registry.example.com"}}}}))
		require.NoError(t, store.Webhook().Create(&portainer.Webhook{Token: string(mode), ResourceID: "s", EndpointID: id, WebhookType: portainer.ServiceWebhook}))
	}

	w := call(h, false, http.MethodPost, "/webhooks/warn", "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	require.Equal(t, 1, updated)

	w = call(h, false, http.MethodPost, "/webhooks/block", "")
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Equal(t, 1, updated)
}
