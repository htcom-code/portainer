package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/jwt"
	"github.com/portainer/portainer/api/kubernetes/cli"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubLDAPService struct {
	portainer.LDAPService
	groups []string
}

func (s stubLDAPService) AuthenticateUser(username, password string, settings *portainer.LDAPSettings) error {
	return nil
}

func (s stubLDAPService) GetUserGroups(username string, settings *portainer.LDAPSettings) ([]string, error) {
	return s.groups, nil
}

func TestAuthenticate_LDAPLookAlikeUsernameIsADifferentUser(t *testing.T) {
	t.Parallel()

	_, dataStore := datastore.MustNewTestStore(t, true, false)

	settings, err := dataStore.Settings().Settings()
	require.NoError(t, err)
	settings.AuthenticationMethod = portainer.AuthenticationLDAP
	settings.LDAPSettings.AutoCreateUsers = true
	settings.LDAPSettings.GroupSearchSettings = []portainer.LDAPGroupSearchSettings{{GroupBaseDN: "dc=portainer,dc=io"}}
	require.NoError(t, dataStore.Settings().UpdateSettings(settings))

	require.NoError(t, dataStore.User().Create(&portainer.User{Username: "initial-admin", Role: portainer.AdministratorRole}))

	victim := portainer.User{Username: "kate", Role: portainer.AdministratorRole}
	require.NoError(t, dataStore.User().Create(&victim))

	kubernetesTeam := portainer.Team{Name: "kubernetes"}
	require.NoError(t, dataStore.Team().Create(&kubernetesTeam))

	jwtService, err := jwt.NewService("1h", dataStore)
	require.NoError(t, err)

	factory, err := cli.NewClientFactory(nil, nil, nil, "", "", "")
	require.NoError(t, err)

	handler := &Handler{
		DataStore:               dataStore,
		LDAPService:             stubLDAPService{groups: []string{"\u212Aubernetes"}},
		JWTService:              jwtService,
		KubernetesClientFactory: factory,
	}

	lookAlike := "\u212Aate"
	jsonPayload, err := json.Marshal(authenticatePayload{Username: lookAlike, Password: "any-password"})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/auth", bytes.NewBuffer(jsonPayload))
	req.Header.Set("Content-Type", "application/json")

	handlerErr := handler.authenticate(httptest.NewRecorder(), req)
	require.Nil(t, handlerErr)

	signedIn, err := dataStore.User().UserByUsername(lookAlike)
	require.NoError(t, err)
	assert.NotEqual(t, victim.ID, signedIn.ID)
	assert.Equal(t, lookAlike, signedIn.Username)
	assert.Equal(t, portainer.StandardUserRole, signedIn.Role)

	memberships, err := dataStore.TeamMembership().TeamMembershipsByUserID(signedIn.ID)
	require.NoError(t, err)
	assert.Empty(t, memberships, "a look-alike LDAP group does not map to a team")
}

func TestTeamExists(t *testing.T) {
	t.Parallel()

	f := func(teamName, group string, expected bool) {
		t.Helper()
		assert.Equal(t, expected, teamExists(teamName, []string{"other", group}))
	}

	// A group matches a team ignoring case
	f("Developers", "developers", true)
	f("\u00C9quipe", "\u00E9quipe", true)

	// A look-alike group does not match a team
	f("kubernetes", "\u212Aubernetes", false)
	f("security", "\u017Fecurity", false)
}

func TestAuthenticate_InternalLoginPolicy(t *testing.T) {
	t.Parallel()

	const password = "a-long-enough-password"

	f := func(method portainer.AuthenticationMethod, policy portainer.InternalAuthPolicy, username, pass string, expectedStatus int) {
		t.Helper()

		handler, dataStore := newOAuthTestHandler(t, stubOAuthService{})

		hash, err := handler.CryptoService.Hash(password)
		require.NoError(t, err)

		// newOAuthTestHandler created the initial administrator, without password
		changeUser(t, dataStore, 1, func(user *portainer.User) { user.Password = hash })

		createUser(t, dataStore, &portainer.User{Username: "other-admin", Role: portainer.AdministratorRole, Password: hash})
		createUser(t, dataStore, &portainer.User{Username: "user", Role: portainer.StandardUserRole, Password: hash})
		createUser(t, dataStore, &portainer.User{Username: "oauth-only", Role: portainer.StandardUserRole})

		changeSettings(t, dataStore, func(settings *portainer.Settings) {
			settings.AuthenticationMethod = method
			settings.InternalAuthPolicy = policy
		})

		jsonPayload, err := json.Marshal(authenticatePayload{Username: username, Password: pass})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/auth", bytes.NewBuffer(jsonPayload))
		req.Header.Set("Content-Type", "application/json")

		handlerErr := handler.authenticate(httptest.NewRecorder(), req)
		if expectedStatus == http.StatusOK {
			require.Nil(t, handlerErr)
			return
		}

		require.NotNil(t, handlerErr)
		assert.Equal(t, expectedStatus, handlerErr.StatusCode)
	}

	unprocessable := http.StatusUnprocessableEntity

	// Nobody: what the server did before the setting existed, and what an unset policy means
	for _, policy := range []portainer.InternalAuthPolicy{portainer.InternalAuthPolicyNobody, ""} {
		f(portainer.AuthenticationOAuth, policy, "admin", password, http.StatusOK)
		f(portainer.AuthenticationOAuth, policy, "other-admin", password, unprocessable)
		f(portainer.AuthenticationOAuth, policy, "user", password, unprocessable)
	}

	// Administrators only
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyAdmins, "admin", password, http.StatusOK)
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyAdmins, "other-admin", password, http.StatusOK)
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyAdmins, "other-admin", "wrong-password", unprocessable)
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyAdmins, "user", password, unprocessable)

	// Everyone with a password
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyEveryone, "admin", password, http.StatusOK)
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyEveryone, "other-admin", password, http.StatusOK)
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyEveryone, "user", password, http.StatusOK)
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyEveryone, "user", "wrong-password", unprocessable)
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyEveryone, "unknown", password, unprocessable)

	// A user created by an OAuth login has no password and cannot sign in with one, even an empty-looking one
	f(portainer.AuthenticationOAuth, portainer.InternalAuthPolicyEveryone, "oauth-only", password, unprocessable)

	// The policy does not apply to the internal method
	f(portainer.AuthenticationInternal, portainer.InternalAuthPolicyNobody, "user", password, http.StatusOK)
}
