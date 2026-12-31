package users

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_updateUserRemovesAccessTokens(t *testing.T) {
	t.Parallel()
	is := assert.New(t)

	_, store := datastore.MustNewTestStore(t, true, true)

	// Create standard user
	user := &portainer.User{ID: 2, Username: "standard", Role: portainer.StandardUserRole}
	err := store.User().Create(user)
	require.NoError(t, err, "error creating user")

	h, _, apiKeyService := newTestHandler(t, store)

	t.Run("standard user deletion removes all associated access tokens", func(t *testing.T) {
		_, _, err := apiKeyService.GenerateApiKey(*user, "test-user-token")
		require.NoError(t, err)

		keys, err := apiKeyService.GetAPIKeys(user.ID)
		require.NoError(t, err)
		is.Len(keys, 1)

		rr := httptest.NewRecorder()

		handlerErr := h.deleteUser(rr, user)
		require.Nil(t, handlerErr)

		is.Equal(http.StatusNoContent, rr.Code)

		keys, err = apiKeyService.GetAPIKeys(user.ID)
		require.NoError(t, err)
		is.Empty(keys)
	})
}

func Test_userUpdate_approval(t *testing.T) {
	t.Parallel()

	_, store := datastore.MustNewTestStore(t, true, true)

	admin := &portainer.User{ID: 1, Username: "admin", Role: portainer.AdministratorRole}
	require.NoError(t, store.User().Create(admin))

	waiting := &portainer.User{ID: 2, Username: "waiting", Role: portainer.StandardUserRole, PendingApproval: true}
	require.NoError(t, store.User().Create(waiting))

	h, _, apiKeyService := newTestHandler(t, store)

	f := func(caller *portainer.User, body string, expectedStatus int, pending bool) {
		t.Helper()

		key, _, err := apiKeyService.GenerateApiKey(*caller, caller.Username+body)
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodPut, "/users/2", strings.NewReader(body))
		r.Header.Set(portainer.APIKeyHeader, key)

		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		require.Equal(t, expectedStatus, rr.Code, rr.Body.String())

		user, err := store.User().Read(waiting.ID)
		require.NoError(t, err)
		assert.Equal(t, pending, user.PendingApproval)
	}

	f(waiting, `{"PendingApproval": false}`, http.StatusForbidden, true)
	f(admin, `{"Username": "renamed"}`, http.StatusOK, true)
	f(admin, `{"PendingApproval": false}`, http.StatusOK, false)
	f(admin, `{"PendingApproval": true}`, http.StatusBadRequest, false)
}
