package stacks

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/docker/imagepolicy"
	"github.com/portainer/portainer/api/filesystem"

	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/require"
)

func refusedImage(t *testing.T) error {
	t.Helper()

	endpoint := &portainer.Endpoint{SecuritySettings: portainer.EndpointSecuritySettings{
		ImagePolicy: portainer.ImagePolicy{Mode: portainer.ImagePolicyBlock, AllowedSources: []string{"registry.example.com"}},
	}}
	err := imagepolicy.Precheck(t.Context(), endpoint, []portainer.ImageReference{{Name: "nginx"}})
	require.Error(t, err)

	return err
}

func TestImagePolicy_refusedRequestsChangeNothing(t *testing.T) {
	t.Parallel()

	h, store := newStackStartHandler(t)
	_, err := mockCreateUser(store)
	require.NoError(t, err)
	endpoint, err := mockCreateEndpoint(store)
	require.NoError(t, err)

	fileService, err := filesystem.NewService(t.TempDir(), "")
	require.NoError(t, err)

	stack := newStartableStack(endpoint.ID)
	stack.Status = portainer.StackStatusInactive
	stack.EntryPoint = "docker-compose.yml"
	stack.ProjectPath, err = fileService.StoreStackFileFromBytes("1", stack.EntryPoint, []byte("before"))
	require.NoError(t, err)
	require.NoError(t, store.Stack().Create(stack))

	deployer := &stubStackDeployer{imageErr: refusedImage(t)}
	h.ComposeStackManager = &stubComposeStackManager{}
	h.StackDeployer = deployer
	h.FileService = fileService

	refused := func(request *http.Request) {
		t.Helper()

		w := httptest.NewRecorder()
		h.ServeHTTP(w, request)
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		require.Contains(t, w.Body.String(), "does not allow nginx")
		require.Contains(t, w.Body.String(), "Allowed image sources: registry.example.com")

		stacks, err := store.Stack().ReadAll()
		require.NoError(t, err)
		require.Len(t, stacks, 1)
		require.Equal(t, portainer.StackStatusInactive, stacks[0].Status)
		require.False(t, deployer.composeDeployed)
	}

	refused(stackStartRequest(stack.ID, endpoint.ID))

	body, err := json.Marshal(updateComposeStackPayload{StackFileContent: "after"})
	require.NoError(t, err)
	refused(mockCreateStackRequestWithSecurityContext(http.MethodPut, fmt.Sprintf("/stacks/1?endpointId=%d", endpoint.ID), bytes.NewReader(body)))

	content, err := fileService.GetFileContent(stack.ProjectPath, stack.EntryPoint)
	require.NoError(t, err)
	require.Equal(t, "before", string(content))
}

func TestImagePolicy_migration(t *testing.T) {
	t.Parallel()

	h, _, deployer := newMigrateHandler(t, portainer.AdministratorRole)
	deployer.deployErr = fmt.Errorf("unable to deploy: %w", refusedImage(t))

	w := httptest.NewRecorder()
	h.ServeHTTP(w, migrateRequest(portainer.AdministratorRole, 1, 2))
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
}
