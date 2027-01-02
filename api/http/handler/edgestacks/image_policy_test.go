package edgestacks

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/roar"

	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/require"
)

func TestImagePolicy(t *testing.T) {
	t.Parallel()

	handler, apiKey := setupHandler(t)

	// The policy of any environment of the edge group counts
	groups := func(id portainer.EdgeGroupID, endpointID portainer.EndpointID, mode portainer.ImagePolicyMode) {
		t.Helper()

		endpoint := createEndpointWithId(t, handler.DataStore, endpointID)
		endpoint.SecuritySettings.ImagePolicy = portainer.ImagePolicy{Mode: mode, AllowedSources: []string{"registry.example.com"}}
		require.NoError(t, handler.DataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
			return errors.Join(
				tx.Endpoint().UpdateEndpoint(endpointID, &endpoint),
				tx.EndpointRelation().Create(&portainer.EndpointRelation{EndpointID: endpointID, EdgeStacks: map[portainer.EdgeStackID]bool{}}),
				tx.EdgeGroup().Create(&portainer.EdgeGroup{ID: id, Name: "group", EndpointIDs: roar.FromSlice([]portainer.EndpointID{endpointID})}),
			)
		}))
	}
	groups(1, 5, portainer.ImagePolicyOff)
	groups(2, 6, portainer.ImagePolicyBlock)
	groups(3, 7, portainer.ImagePolicyWarn)

	call := func(method, url string, payload any) *httptest.ResponseRecorder {
		t.Helper()

		body, err := json.Marshal(payload)
		require.NoError(t, err)

		r := httptest.NewRequest(method, url, bytes.NewReader(body))
		r.Header.Set("x-api-key", apiKey)

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)

		return w
	}

	const (
		allowed = "services:\n  web:\n    image: registry.example.com/web\n"
		refused = "services:\n  web:\n    image: nginx\n"
	)

	create := func(name, content string, edgeGroups ...portainer.EdgeGroupID) *httptest.ResponseRecorder {
		t.Helper()

		return call(http.MethodPost, "/edge_stacks/create/string", edgeStackFromStringPayload{
			Name: name, StackFileContent: content, EdgeGroups: edgeGroups, DeploymentType: portainer.EdgeStackDeploymentCompose,
		})
	}

	w := create("refused", refused, 1, 2)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "does not allow nginx")

	require.NoError(t, handler.DataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		stacks, err := tx.EdgeStack().EdgeStacks()
		require.Empty(t, stacks)

		return err
	}))

	require.Equal(t, http.StatusOK, create("warned", refused, 1, 3).Code)
	w = create("allowed", allowed, 1, 2)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var stack portainer.EdgeStack
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &stack))

	w = call(http.MethodPut, "/edge_stacks/2", updateEdgeStackPayload{StackFileContent: refused, UpdateVersion: true, EdgeGroups: []portainer.EdgeGroupID{1, 2}})
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	files, err := os.ReadDir(stack.ProjectPath)
	require.NoError(t, err)
	require.Len(t, files, 1, "no temporary file is left")

	content, err := handler.FileService.GetFileContent(stack.ProjectPath, stack.EntryPoint)
	require.NoError(t, err)
	require.Equal(t, allowed, string(content))

	// The first one only becomes a problem with another group
	w = call(http.MethodPut, "/edge_stacks/1", updateEdgeStackPayload{StackFileContent: refused, EdgeGroups: []portainer.EdgeGroupID{2}})
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
}
