package users

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/inprocess"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A caller that reaches the API through the MCP endpoint may rename a user,
// but not make one an administrator or set a password. The same request made
// to the API directly is unaffected.
func Test_userUpdate_inProcessCannotGrantAccess(t *testing.T) {
	t.Parallel()

	_, store := datastore.MustNewTestStore(t, true, true)

	admin := &portainer.User{ID: 1, Username: "admin", Role: portainer.AdministratorRole}
	require.NoError(t, store.User().Create(admin))

	standard := &portainer.User{ID: 2, Username: "standard", Role: portainer.StandardUserRole}
	require.NoError(t, store.User().Create(standard))

	h, _, apiKeyService := newTestHandler(t, store)

	adminKey, _, err := apiKeyService.GenerateApiKey(*admin, "admin key")
	require.NoError(t, err)

	dispatcher := inprocess.NewDispatcher()
	dispatcher.Bind(http.StripPrefix("/api", h))

	role := func() portainer.UserRole {
		user, err := store.User().Read(standard.ID)
		require.NoError(t, err)

		return user.Role
	}

	for _, body := range []string{`{"Role": 1}`, `{"NewPassword": "a-new-long-password-1"}`, `{"Username": "renamed", "Role": 1}`, `{"PendingApproval": false}`} {
		resp, err := dispatcher.Do(t.Context(), &inprocess.Request{
			Method:     http.MethodPut,
			Path:       "/users/2",
			Body:       []byte(body),
			Restricted: true,
			Credential: inprocess.APIKeyCredential(adminKey),
		})
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, body)
		assert.Contains(t, string(resp.Body), "Passwords, roles and approvals cannot be changed through the MCP endpoint", body)
	}

	assert.Equal(t, portainer.StandardUserRole, role())

	resp, err := dispatcher.Do(t.Context(), &inprocess.Request{
		Method:     http.MethodPut,
		Path:       "/users/2",
		Body:       []byte(`{"Username": "renamed"}`),
		Credential: inprocess.APIKeyCredential(adminKey),
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode, string(resp.Body))

	// Without the additional protection the endpoint changes what the
	// administrator behind the call can change.
	resp, err = dispatcher.Do(t.Context(), &inprocess.Request{
		Method:     http.MethodPut,
		Path:       "/users/2",
		Body:       []byte(`{"Role": 1}`),
		Credential: inprocess.APIKeyCredential(adminKey),
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode, string(resp.Body))
	assert.Equal(t, portainer.AdministratorRole, role())

	// So does the administrator who talks to the API directly.
	r := httptest.NewRequest(http.MethodPut, "/users/2", strings.NewReader(`{"Role": 1}`))
	r.Header.Set(portainer.APIKeyHeader, adminKey)

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, portainer.AdministratorRole, role())
}
