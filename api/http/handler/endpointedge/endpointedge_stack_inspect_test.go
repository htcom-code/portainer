package endpointedge

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"

	"github.com/stretchr/testify/require"
)

func TestEndpointEdgeStackInspectRejectsUnassignedStack(t *testing.T) {
	t.Parallel()
	handler := mustSetupHandler(t)

	endpointID := portainer.EndpointID(10)
	require.NoError(t, createEndpoint(handler, portainer.Endpoint{
		ID:     endpointID,
		Name:   "endpoint-10",
		Type:   portainer.EdgeAgentOnDockerEnvironment,
		URL:    "https://portainer.io:9443",
		EdgeID: "edge-id",
	}, portainer.EndpointRelation{EndpointID: endpointID}))

	edgeStackID := portainer.EdgeStackID(99)
	edgeStack := &portainer.EdgeStack{
		ID:         edgeStackID,
		Name:       "unassigned-stack",
		EntryPoint: "docker-compose.yml",
	}
	require.NoError(t, handler.DataStore.EdgeStack().Create(edgeStackID, edgeStack))

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("/api/endpoints/%d/edge/stacks/%d", endpointID, edgeStackID), nil)
	require.NoError(t, err)

	req.Header.Set(portainer.PortainerAgentEdgeIDHeader, "edge-id")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code)
}

func TestEndpointEdgeStackInspectAllowsAssignedStack(t *testing.T) {
	t.Parallel()
	handler := mustSetupHandler(t)

	fileName := "docker-compose.yml"
	edgeStackID := portainer.EdgeStackID(100)

	projectPath, err := handler.FileService.StoreEdgeStackFileFromBytes(strconv.Itoa(int(edgeStackID)), fileName, []byte("version: '3'"))
	require.NoError(t, err)

	edgeStack := &portainer.EdgeStack{
		ID:          edgeStackID,
		Name:        "assigned-stack",
		EntryPoint:  fileName,
		ProjectPath: projectPath,
	}
	require.NoError(t, handler.DataStore.EdgeStack().Create(edgeStackID, edgeStack))

	endpointID := portainer.EndpointID(11)
	require.NoError(t, createEndpoint(handler, portainer.Endpoint{
		ID:     endpointID,
		Name:   "endpoint-11",
		Type:   portainer.EdgeAgentOnDockerEnvironment,
		URL:    "https://portainer.io:9443",
		EdgeID: "edge-id",
	}, portainer.EndpointRelation{
		EndpointID: endpointID,
		EdgeStacks: map[portainer.EdgeStackID]bool{edgeStackID: true},
	}))

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("/api/endpoints/%d/edge/stacks/%d", endpointID, edgeStackID), nil)
	require.NoError(t, err)

	req.Header.Set(portainer.PortainerAgentEdgeIDHeader, "edge-id")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
}

func TestEndpointEdgeStackInspectImagePolicy(t *testing.T) {
	t.Parallel()
	handler := mustSetupHandler(t)

	projectPath, err := handler.FileService.StoreEdgeStackFileFromBytes("101", "docker-compose.yml", []byte("services:\n  web:\n    image: nginx\n"))
	require.NoError(t, err)
	require.NoError(t, handler.DataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return tx.EdgeStack().Create(101, &portainer.EdgeStack{ID: 101, Name: "web", EntryPoint: "docker-compose.yml", ProjectPath: projectPath})
	}))

	f := func(id portainer.EndpointID, mode portainer.ImagePolicyMode, expected int) {
		t.Helper()

		require.NoError(t, createEndpoint(handler, portainer.Endpoint{
			ID: id, Type: portainer.EdgeAgentOnDockerEnvironment, EdgeID: "edge-id",
			SecuritySettings: portainer.EndpointSecuritySettings{ImagePolicy: portainer.ImagePolicy{Mode: mode, AllowedSources: []string{"registry.example.com"}}},
		}, portainer.EndpointRelation{EndpointID: id, EdgeStacks: map[portainer.EdgeStackID]bool{101: true}}))

		// The agent asks more than once
		for range 2 {
			req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/endpoints/%d/edge/stacks/101", id), nil)
			req.Header.Set(portainer.PortainerAgentEdgeIDHeader, "edge-id")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			require.Equal(t, expected, rec.Code, rec.Body.String())
		}
	}

	f(21, portainer.ImagePolicyOff, http.StatusOK)
	f(22, portainer.ImagePolicyWarn, http.StatusOK)
	f(23, portainer.ImagePolicyBlock, http.StatusForbidden)

	status, err := handler.DataStore.EdgeStackStatus().Read(101, 23)
	require.NoError(t, err)
	require.Len(t, status.Status, 1)
	require.Equal(t, portainer.EdgeStackStatusError, status.Status[0].Type)
	require.Contains(t, status.Status[0].Error, "does not allow nginx")
}
