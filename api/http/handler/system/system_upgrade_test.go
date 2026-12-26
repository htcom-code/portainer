package system

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/apikey"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/testhelpers"
	"github.com/portainer/portainer/api/jwt"

	"github.com/stretchr/testify/require"
)

func TestSystemUpgradeIsRefused(t *testing.T) {
	t.Parallel()

	_, store := datastore.MustNewTestStore(t, true, true)

	admin := &portainer.User{ID: 1, Username: "admin", Role: portainer.AdministratorRole}
	require.NoError(t, store.User().Create(admin))

	jwtService, err := jwt.NewService("1h", store)
	require.NoError(t, err)

	apiKeyService := apikey.NewAPIKeyService(store.APIKeyRepository(), store.User())
	bouncer := security.NewRequestBouncer(t.Context(), store, jwtService, apiKeyService)

	token, _, err := jwtService.GenerateToken(&portainer.TokenData{ID: admin.ID, Username: admin.Username, Role: admin.Role})
	require.NoError(t, err)

	// No platform service: the refusal must not depend on the environment.
	h := NewHandler(bouncer, &portainer.Status{}, store, nil)

	for name, payload := range map[string]string{
		"licence of the accepted form": `{"License":"3-abcdef"}`,
		"no licence":                   `{}`,
		"no payload":                   "",
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/system/upgrade", strings.NewReader(payload))
			testhelpers.AddTestSecurityCookie(req, token)

			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)

			require.Equal(t, http.StatusForbidden, rr.Code)
			require.Contains(t, rr.Body.String(), "fork of Portainer CE")
		})
	}
}
