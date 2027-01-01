package security

import (
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/pkg/authorization"

	"github.com/stretchr/testify/require"
)

func TestCheckReadOnlyRole(t *testing.T) {
	t.Parallel()

	tests := []struct {
		target  string
		method  string
		wantErr error
	}{
		{target: "/api/endpoints/1/docker/containers/json"},
		{target: "/api/endpoints/1/docker/containers/abc/logs?stdout=1"},
		{target: "/api/endpoints/1/docker/containers/abc/stats"},
		{target: "/api/endpoints/1/docker/images/get/json"},
		{target: "/api/endpoints/1/docker/secrets"},
		{target: "/api/endpoints/1/docker/containers/abc/start", method: http.MethodPost, wantErr: ErrReadOnlyMethod},
		{target: "/api/endpoints/1/docker/containers/abc/archive?path=/etc", wantErr: ErrReadOnlyContent},
		{target: "/api/endpoints/1/docker/containers/abc/archive", method: http.MethodHead, wantErr: ErrReadOnlyContent},
		{target: "/api/endpoints/1/docker/v1.44/containers/abc/export", wantErr: ErrReadOnlyContent},
		{target: "/api/endpoints/1/docker/images/get?names=a", wantErr: ErrReadOnlyContent},
		{target: "/api/endpoints/1/docker/images/a/b/get", wantErr: ErrReadOnlyContent},
		{target: "/api/endpoints/1/agent/docker/v2/browse/ls?volumeID=a"},
		{target: "/api/endpoints/1/agent/docker/v2/browse/get?volumeID=a", wantErr: ErrReadOnlyContent},
		{target: "/api/endpoints/1/kubernetes/api/v1/pods"},
		{target: "/api/endpoints/1/kubernetes/api/v1/secrets", wantErr: ErrReadOnlyContent},
		{target: "/api/endpoints/1/kubernetes/api/v1/namespaces/a/secrets/b", wantErr: ErrReadOnlyContent},
		{target: "/api/endpoints/1/kubernetes/api/v1/watch/secrets", wantErr: ErrReadOnlyContent},
		{target: "/api/endpoints/1/kubernetes/helm/release", wantErr: ErrReadOnlyContent},
		{target: "/api/kubernetes/1/secrets/count"},
		{target: "/api/kubernetes/1/secrets", wantErr: ErrReadOnlyContent},
		{target: "/api/kubernetes/1/namespaces/a/secrets/b", wantErr: ErrReadOnlyContent},
		{target: "/api/kubernetes/1/configmaps"},
		{target: "/api/stacks/1"},
		{target: "/api/stacks/1/webhook_secret", wantErr: ErrReadOnlyCredential},
		{target: "/api/notifications/webhooks/1/secret", wantErr: ErrReadOnlyCredential},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target, func(t *testing.T) {
			t.Parallel()

			r := httptest.NewRequest(tt.method, tt.target, nil)
			require.ErrorIs(t, CheckReadOnlyRole(r), tt.wantErr)
		})
	}
}

// The role is read on every request, and limits a key or session of its user.
func TestAuthorizedEndpointOperation_readOnlyRole(t *testing.T) {
	t.Parallel()

	_, store := datastore.MustNewTestStore(t, true, false)

	const userID = portainer.UserID(2)
	endpoint := &portainer.Endpoint{ID: 1, GroupID: 1}

	setRole := func(id portainer.RoleID) {
		endpoint.UserAccessPolicies = portainer.UserAccessPolicies{userID: {RoleID: id}}
	}

	require.NoError(t, store.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return tx.EndpointGroup().Create(&portainer.EndpointGroup{ID: 1, Name: "group"})
	}))

	bouncer := &RequestBouncer{dataStore: store}

	do := func(method string, role portainer.UserRole) error {
		r := httptest.NewRequest(method, "/api/endpoints/1/docker/containers/json", nil)
		r = r.WithContext(StoreTokenData(r, &portainer.TokenData{ID: userID, Role: role}))

		return bouncer.AuthorizedEndpointOperation(r, endpoint)
	}

	setRole(authorization.StandardRoleID)
	require.NoError(t, do(http.MethodPost, portainer.StandardUserRole))

	setRole(authorization.ReadOnlyRoleID)
	require.ErrorIs(t, do(http.MethodPost, portainer.StandardUserRole), ErrReadOnlyMethod)
	require.NoError(t, do(http.MethodGet, portainer.StandardUserRole))
	require.NoError(t, do(http.MethodPost, portainer.AdministratorRole))

	endpoint.UserAccessPolicies = nil
	require.Error(t, do(http.MethodGet, portainer.StandardUserRole))
}
