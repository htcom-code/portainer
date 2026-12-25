package users

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/apikey"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/internal/testhelpers"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_accessTokenExpiryAndReadOnly(t *testing.T) {
	t.Parallel()

	_, store := datastore.MustNewTestStore(t, true, true)

	user := &portainer.User{ID: 1, Username: "admin", Role: portainer.AdministratorRole}
	require.NoError(t, store.User().Create(user))

	h, jwtService, apiKeyService := newTestHandler(t, store)
	h.CryptoService = testhelpers.NewCryptoService()

	session, _, err := jwtService.GenerateToken(&portainer.TokenData{ID: user.ID, Username: user.Username, Role: user.Role})
	require.NoError(t, err)

	create := func(body string, authenticate func(r *http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/users/1/tokens", strings.NewReader(body))
		authenticate(r)

		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)

		return rr
	}

	withSession := func(r *http.Request) { testhelpers.AddTestSecurityCookie(r, session) }
	withKey := func(key string) func(r *http.Request) {
		return func(r *http.Request) { r.Header.Set(portainer.APIKeyHeader, key) }
	}

	expiry := time.Now().Add(24 * time.Hour).Unix()

	// A key with both limits, created from a session.
	rr := create(fmt.Sprintf(`{"password": "p", "description": "ci", "expiresAt": %d, "readOnly": true}`, expiry), withSession)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	var created accessTokenResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &created))
	assert.Equal(t, expiry, created.APIKey.ExpiresAt)
	assert.True(t, created.APIKey.ReadOnly)

	// Without the fields a key is what it always was: unlimited.
	rr = create(`{"password": "p", "description": "plain"}`, withSession)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	var plain accessTokenResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &plain))
	assert.Zero(t, plain.APIKey.ExpiresAt)
	assert.False(t, plain.APIKey.ReadOnly)

	// An expiry in the past is a mistake.
	for _, past := range []int64{1, time.Now().Unix() - 1, -5} {
		rr = create(fmt.Sprintf(`{"password": "p", "description": "x", "expiresAt": %d}`, past), withSession)
		require.Equal(t, http.StatusBadRequest, rr.Code, "expiresAt %d", past)
		assert.Contains(t, rr.Body.String(), "must be in the future")
	}

	// The list shows the limits, and when the key was last used.
	r := httptest.NewRequest(http.MethodGet, "/users/1/tokens", nil)
	withSession(r)

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	require.Equal(t, http.StatusOK, rr.Code)

	var listed []map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &listed))
	require.Len(t, listed, 2)

	for _, key := range listed {
		for _, field := range []string{"expiresAt", "readOnly", "lastUsed", "dateCreated", "prefix"} {
			assert.Contains(t, key, field)
		}

		assert.NotContains(t, key, "digest")
	}

	// No API key creates another key, limited or not: a key that expires
	// could otherwise renew itself, and a read-only one write itself a
	// successor without the limit.
	expiring, _, err := apiKeyService.GenerateApiKey(*user, "expiring", apikey.Options{ExpiresAt: expiry})
	require.NoError(t, err)

	for name, key := range map[string]string{"read-only and expiring": created.RawAPIKey, "unlimited": plain.RawAPIKey, "expiring": expiring} {
		rr = create(`{"password": "p", "description": "successor"}`, withKey(key))
		assert.Contains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, rr.Code, name)
	}

	keys, err := apiKeyService.GetAPIKeys(user.ID)
	require.NoError(t, err)
	assert.Len(t, keys, 3, "no key was created with a key")

	// A read-only key cannot remove keys either, its own included.
	// The request as the server routes it: sent below /api, which the
	// top-level handler strips.
	r = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/users/1/tokens/%d", created.APIKey.ID), nil)
	r.URL.Path = strings.TrimPrefix(r.URL.Path, "/api")
	withKey(created.RawAPIKey)(r)

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
	require.Contains(t, rr.Body.String(), "GET and HEAD")

	// There is no route that changes a key: the limits of a key are final.
	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodPost} {
		r = httptest.NewRequest(method, fmt.Sprintf("/users/1/tokens/%d", created.APIKey.ID), strings.NewReader(`{"readOnly": false, "expiresAt": 0}`))
		withSession(r)

		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		assert.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, rr.Code, method)
	}

	stored, err := apiKeyService.GetAPIKey(created.APIKey.ID)
	require.NoError(t, err)
	assert.True(t, stored.ReadOnly)
	assert.Equal(t, expiry, stored.ExpiresAt)
}
