package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/crypto"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/jwt"
	"github.com/portainer/portainer/api/kubernetes/cli"
	"github.com/portainer/portainer/api/oauth"
	"github.com/portainer/portainer/api/oauth/oauthtest"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubOAuthService asserts an identity without talking to a provider
type stubOAuthService struct {
	info portainer.OAuthUserInfo
}

func (s stubOAuthService) AuthCodeURL(provider *portainer.OAuthProvider, state, codeVerifier, nonce string) string {
	return "https://provider.example.com/authorize?state=" + url.QueryEscape(state)
}

func (s stubOAuthService) Authenticate(ctx context.Context, provider *portainer.OAuthProvider, code, codeVerifier, nonce string) (*portainer.OAuthUserInfo, error) {
	info := s.info
	if info.Subject == "" {
		info.Subject = info.Username
	}

	return &info, nil
}

// newOAuthTestHandler returns a handler over a real datastore with OAuth active and the given providers.
// User 1 is the initial administrator.
func newOAuthTestHandler(t *testing.T, service portainer.OAuthService, providers ...portainer.OAuthProvider) (*Handler, dataservices.DataStore) {
	t.Helper()

	_, dataStore := datastore.MustNewTestStore(t, true, false)

	changeSettings(t, dataStore, func(settings *portainer.Settings) {
		settings.AuthenticationMethod = portainer.AuthenticationOAuth
		settings.OAuthProviders = providers
	})

	createUser(t, dataStore, &portainer.User{Username: "admin", Role: portainer.AdministratorRole})

	jwtService, err := jwt.NewService("1h", dataStore)
	require.NoError(t, err)

	factory, err := cli.NewClientFactory(nil, nil, nil, "", "", "")
	require.NoError(t, err)

	return &Handler{
		DataStore:               dataStore,
		OAuthService:            service,
		OAuthStates:             oauth.NewStateStore(),
		JWTService:              jwtService,
		CryptoService:           crypto.Service{},
		KubernetesClientFactory: factory,
		passwordStrengthChecker: security.NewPasswordStrengthChecker(settingsReader{t: t, dataStore: dataStore}),
	}, dataStore
}

// startLogin calls the login endpoint like a browser clicking a provider button. It returns the
// authorization request the browser is redirected to and the cookies it now holds.
func startLogin(t *testing.T, handler *Handler, providerID string, cookies []*http.Cookie) (*url.URL, []*http.Cookie) {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/"+providerID+"/login", nil)
	req = mux.SetURLVars(req, map[string]string{"id": providerID})
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	rr := httptest.NewRecorder()
	require.Nil(t, handler.oauthLogin(rr, req))
	require.Equal(t, http.StatusFound, rr.Code)

	location, err := url.Parse(rr.Header().Get("Location"))
	require.NoError(t, err)

	return location, rr.Result().Cookies()
}

func validate(handler *Handler, code, state string, cookies []*http.Cookie) (*httptest.ResponseRecorder, int) {
	body, _ := json.Marshal(oauthPayload{Code: code, State: state})

	req := httptest.NewRequest(http.MethodPost, "/auth/oauth/validate", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	rr := httptest.NewRecorder()
	if handlerErr := handler.validateOAuth(rr, req); handlerErr != nil {
		return rr, handlerErr.StatusCode
	}

	return rr, rr.Code
}

// signIn runs a whole login against a fake provider and returns the status of the validation
func signIn(t *testing.T, handler *Handler, srv *oauthtest.Server, providerID string) int {
	t.Helper()

	location, cookies := startLogin(t, handler, providerID, nil)

	code, state, err := srv.Authorize(location.String())
	require.NoError(t, err)

	_, status := validate(handler, code, state, cookies)

	return status
}

func userOfIdentity(t *testing.T, dataStore dataservices.DataStore, providerID, subject string) *portainer.User {
	t.Helper()

	identity, err := dataStore.OAuthIdentity().IdentityByProviderSubject(providerID, subject)
	require.NoError(t, err)

	return getUser(t, dataStore, identity.UserID)
}

func TestOAuthLogin_StartsAServerSideLogin(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	provider := srv.Provider(portainer.OAuthProviderKindGoogle)
	handler, _ := newOAuthTestHandler(t, oauth.NewService(), provider)

	location, cookies := startLogin(t, handler, provider.ID, nil)

	query := location.Query()
	assert.NotEmpty(t, query.Get("state"))
	assert.NotEmpty(t, query.Get("nonce"))
	assert.NotEmpty(t, query.Get("code_challenge"))
	assert.Equal(t, "S256", query.Get("code_challenge_method"))
	assert.False(t, query.Has("code_verifier"))

	require.Len(t, cookies, 1)
	assert.Equal(t, oauthBindingCookie, cookies[0].Name)
	assert.True(t, cookies[0].HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, cookies[0].SameSite)
	assert.Equal(t, "/", cookies[0].Path)
	assert.NotContains(t, location.String(), cookies[0].Value, "the binding is not sent to the provider")

	// A second tab of the same browser keeps the binding and gets its own state
	otherLocation, otherCookies := startLogin(t, handler, provider.ID, cookies)
	assert.Equal(t, cookies[0].Value, otherCookies[0].Value)
	assert.NotEqual(t, query.Get("state"), otherLocation.Query().Get("state"))

	// Unknown provider
	req := mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/auth/oauth/unknown/login", nil), map[string]string{"id": "unknown"})
	handlerErr := handler.oauthLogin(httptest.NewRecorder(), req)
	require.NotNil(t, handlerErr)
	assert.Equal(t, http.StatusNotFound, handlerErr.StatusCode)
}

func TestValidateOAuth_OIDCEndToEnd(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	provider := srv.Provider(portainer.OAuthProviderKindGoogle)
	provider.OAuthAutoCreateUsers = true
	handler, dataStore := newOAuthTestHandler(t, oauth.NewService(), provider)

	location, cookies := startLogin(t, handler, provider.ID, nil)
	code, state, err := srv.Authorize(location.String())
	require.NoError(t, err)

	rr, status := validate(handler, code, state, cookies)
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, rr.Body.String(), `"jwt"`)

	user := userOfIdentity(t, dataStore, provider.ID, "subject-1")
	assert.Equal(t, "test-oauth-user@example.com", user.Username)
	assert.Equal(t, portainer.StandardUserRole, user.Role)

	// The next login lands in the same account, even after the name changed at the provider
	srv.Set(func(srv *oauthtest.Server) { srv.Email = "renamed@example.com" })
	require.Equal(t, http.StatusOK, signIn(t, handler, srv, provider.ID))

	assert.Len(t, getUsers(t, dataStore), 2)

	// A tampered id_token is refused and creates nothing
	srv.Set(func(srv *oauthtest.Server) { srv.TamperIDToken = true })
	require.Equal(t, http.StatusForbidden, signIn(t, handler, srv, provider.ID))

	_, err = dataStore.OAuthIdentity().IdentityByProviderSubject(provider.ID, "someone-else")
	require.True(t, dataStore.IsErrObjectNotFound(err))
}

func TestValidateOAuth_StateIsCheckedByTheServer(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	provider := srv.Provider(portainer.OAuthProviderKindGoogle)
	provider.OAuthAutoCreateUsers = true
	handler, dataStore := newOAuthTestHandler(t, oauth.NewService(), provider)

	begin := func() (code, state string, cookies []*http.Cookie) {
		location, cookies := startLogin(t, handler, provider.ID, nil)
		code, state, err := srv.Authorize(location.String())
		require.NoError(t, err)

		return code, state, cookies
	}

	// A state the server never issued
	code, _, cookies := begin()
	_, status := validate(handler, code, "made-up-state", cookies)
	assert.Equal(t, http.StatusForbidden, status)

	// No state at all
	_, status = validate(handler, code, "", cookies)
	assert.Equal(t, http.StatusBadRequest, status)

	// A state presented without the cookie of the browser that started the login
	code, state, cookies := begin()
	_, status = validate(handler, code, state, nil)
	assert.Equal(t, http.StatusForbidden, status)

	// ...which burnt it, the right browser cannot use it any more either
	_, status = validate(handler, code, state, cookies)
	assert.Equal(t, http.StatusForbidden, status)

	// A state presented by another browser (login CSRF: an attacker hands over their own code and state)
	code, state, _ = begin()
	_, _, victimCookies := begin()
	_, status = validate(handler, code, state, victimCookies)
	assert.Equal(t, http.StatusForbidden, status)

	// Replay: a state works once
	code, state, cookies = begin()
	_, status = validate(handler, code, state, cookies)
	require.Equal(t, http.StatusOK, status)
	_, status = validate(handler, code, state, cookies)
	assert.Equal(t, http.StatusForbidden, status)

	// Only the one successful login created a user
	assert.Len(t, getUsers(t, dataStore), 2)

	// A login for a provider that was removed in the meantime
	code, state, cookies = begin()
	changeSettings(t, dataStore, func(settings *portainer.Settings) { settings.OAuthProviders = nil })
	_, status = validate(handler, code, state, cookies)
	assert.Equal(t, http.StatusForbidden, status)

	// OAuth turned off
	changeSettings(t, dataStore, func(settings *portainer.Settings) {
		settings.AuthenticationMethod = portainer.AuthenticationInternal
	})
	_, status = validate(handler, code, state, cookies)
	assert.Equal(t, http.StatusForbidden, status)
}

func TestValidateOAuth_SameUsernameFromTwoProvidersDoesNotCollide(t *testing.T) {
	t.Parallel()

	googleSrv := oauthtest.NewServer()
	defer googleSrv.Close()
	githubSrv := oauthtest.NewServer()
	defer githubSrv.Close()

	google := googleSrv.Provider(portainer.OAuthProviderKindGoogle)
	google.UserIdentifier = "username"
	google.OAuthAutoCreateUsers = true

	github := githubSrv.Provider(portainer.OAuthProviderKindGitHub)
	github.OAuthAutoCreateUsers = true

	googleSrv.Set(func(srv *oauthtest.Server) { srv.Username = "octocat" })
	githubSrv.Set(func(srv *oauthtest.Server) { srv.Username = "octocat" })

	handler, dataStore := newOAuthTestHandler(t, oauth.NewService(), google, github)

	require.Equal(t, http.StatusOK, signIn(t, handler, googleSrv, google.ID))
	require.Equal(t, http.StatusOK, signIn(t, handler, githubSrv, github.ID))

	googleUser := userOfIdentity(t, dataStore, google.ID, "subject-1")
	githubUser := userOfIdentity(t, dataStore, github.ID, "4242")

	assert.NotEqual(t, googleUser.ID, githubUser.ID, "the same name at two providers is two accounts")
	assert.Equal(t, "octocat", googleUser.Username)
	assert.Equal(t, "octocat@github", githubUser.Username)

	// Each identity keeps landing in its own account
	require.Equal(t, http.StatusOK, signIn(t, handler, githubSrv, github.ID))
	require.Equal(t, http.StatusOK, signIn(t, handler, googleSrv, google.ID))
	assert.Equal(t, githubUser.ID, userOfIdentity(t, dataStore, github.ID, "4242").ID)

	assert.Len(t, getUsers(t, dataStore), 3)

	// Another GitHub account that took the same login does not get either account, and when the
	// qualified name is taken too it is refused
	githubSrv.Set(func(srv *oauthtest.Server) { srv.UserInfo = map[string]any{"id": 9999, "login": "octocat"} })
	require.Equal(t, http.StatusForbidden, signIn(t, handler, githubSrv, github.ID))

	// Without automatic provisioning a name that exists is not a way in
	changeSettings(t, dataStore, func(settings *portainer.Settings) {
		settings.OAuthProviders[1].OAuthAutoCreateUsers = false
	})

	githubSrv.Set(func(srv *oauthtest.Server) { srv.UserInfo = map[string]any{"id": 7, "login": "admin"} })
	require.Equal(t, http.StatusForbidden, signIn(t, handler, githubSrv, github.ID))
}

func TestValidateOAuth_ExistingUserMatching(t *testing.T) {
	t.Parallel()

	f := func(name string, match portainer.OAuthUserMatch, info portainer.OAuthUserInfo, autoCreate bool, expectedStatus int, expectVictim bool) {
		t.Helper()

		provider := portainer.OAuthProvider{ID: "sso", Kind: portainer.OAuthProviderKindCustom, ExistingUserMatch: match, OAuthAutoCreateUsers: autoCreate}
		handler, dataStore := newOAuthTestHandler(t, stubOAuthService{info: info}, provider)

		victim := &portainer.User{Username: "alice@example.com", Role: portainer.AdministratorRole}
		createUser(t, dataStore, victim)

		_, cookies := startLogin(t, handler, provider.ID, nil)
		state, _, err := handler.OAuthStates.Create(provider.ID, cookies[0].Value)
		require.NoError(t, err)

		_, status := validate(handler, "code", state, cookies)
		require.Equal(t, expectedStatus, status, name)

		if expectedStatus != http.StatusOK {
			_, err := dataStore.OAuthIdentity().IdentityByProviderSubject(provider.ID, info.Subject)
			require.True(t, dataStore.IsErrObjectNotFound(err), name)

			return
		}

		user := userOfIdentity(t, dataStore, provider.ID, info.Subject)
		assert.Equal(t, expectVictim, user.ID == victim.ID, name)
	}

	alice := portainer.OAuthUserInfo{Subject: "s1", Username: "alice@example.com", Email: "alice@example.com", EmailVerified: true}
	unverified := portainer.OAuthUserInfo{Subject: "s1", Username: "alice@example.com", Email: "alice@example.com"}
	otherName := portainer.OAuthUserInfo{Subject: "s1", Username: "alice", Email: "alice@example.com", EmailVerified: true}

	// By default nothing attaches a provider identity to an existing account
	f("no matching, no provisioning", portainer.OAuthUserMatchNone, alice, false, http.StatusForbidden, false)
	f("no matching, provisioning", portainer.OAuthUserMatchNone, alice, true, http.StatusOK, false)
	f("unset matching", "", alice, true, http.StatusOK, false)

	// A verified e-mail does, when the provider allows it
	f("verified e-mail", portainer.OAuthUserMatchVerifiedEmail, alice, false, http.StatusOK, true)
	f("verified e-mail, other user identifier", portainer.OAuthUserMatchVerifiedEmail, otherName, false, http.StatusOK, true)

	// An unverified one never does
	f("unverified e-mail", portainer.OAuthUserMatchVerifiedEmail, unverified, false, http.StatusForbidden, false)
	f("unverified e-mail, provisioning", portainer.OAuthUserMatchVerifiedEmail, unverified, true, http.StatusOK, false)

	// The user identifier does only for the converted single configuration
	f("username", portainer.OAuthUserMatchUsername, unverified, false, http.StatusOK, true)
}

func TestValidateOAuth_LinkedAccountIsNotTakenByAnotherSubject(t *testing.T) {
	t.Parallel()

	provider := portainer.OAuthProvider{ID: "sso", Kind: portainer.OAuthProviderKindCustom, ExistingUserMatch: portainer.OAuthUserMatchUsername}
	handler, dataStore := newOAuthTestHandler(t, stubOAuthService{}, provider)

	createUser(t, dataStore, &portainer.User{Username: "alice", Role: portainer.AdministratorRole})

	login := func(subject string) int {
		handler.OAuthService = stubOAuthService{info: portainer.OAuthUserInfo{Subject: subject, Username: "alice"}}

		_, cookies := startLogin(t, handler, provider.ID, nil)
		state, _, err := handler.OAuthStates.Create(provider.ID, cookies[0].Value)
		require.NoError(t, err)

		_, status := validate(handler, "code", state, cookies)

		return status
	}

	// The first identity named alice is linked to the existing user
	require.Equal(t, http.StatusOK, login("first"))
	require.Equal(t, http.StatusOK, login("first"))

	// A different account of the same provider that now carries the name is not
	require.Equal(t, http.StatusForbidden, login("second"))

	// Once the user is removed, its link no longer lets anyone in
	alice := userOfIdentity(t, dataStore, provider.ID, "first")
	deleteUser(t, dataStore, alice.ID)
	require.Equal(t, http.StatusForbidden, login("first"))
}

func TestValidateOAuth_AllowedEmailDomains(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	provider := srv.Provider(portainer.OAuthProviderKindGoogle)
	provider.OAuthAutoCreateUsers = true
	provider.AllowedEmailDomains = []string{"example.com"}
	handler, dataStore := newOAuthTestHandler(t, oauth.NewService(), provider)

	// Verified address in the domain
	require.Equal(t, http.StatusOK, signIn(t, handler, srv, provider.ID))

	// Verified address in another domain
	srv.Set(func(srv *oauthtest.Server) { srv.Subject = "subject-2"; srv.Email = "jdoe@other.org" })
	require.Equal(t, http.StatusForbidden, signIn(t, handler, srv, provider.ID))

	// Unverified address in the domain
	srv.Set(func(srv *oauthtest.Server) {
		srv.Subject = "subject-3"
		srv.Email = "eve@example.com"
		srv.EmailVerified = false
	})
	require.Equal(t, http.StatusForbidden, signIn(t, handler, srv, provider.ID))

	// A linked account that left the domain is refused as well
	srv.Set(func(srv *oauthtest.Server) {
		srv.Subject = "subject-1"
		srv.Email = "moved@other.org"
		srv.EmailVerified = true
	})
	require.Equal(t, http.StatusForbidden, signIn(t, handler, srv, provider.ID))

	assert.Len(t, getUsers(t, dataStore), 2)
}

func TestValidateOAuth_GitHubUnverifiedEmailRefused(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	provider := srv.Provider(portainer.OAuthProviderKindGitHub)
	provider.ExistingUserMatch = portainer.OAuthUserMatchVerifiedEmail
	handler, dataStore := newOAuthTestHandler(t, oauth.NewService(), provider)

	victim := &portainer.User{Username: "alice@example.com", Role: portainer.AdministratorRole}
	createUser(t, dataStore, victim)

	// The attacker sets the victim's address on their profile, and as unverified primary address
	srv.Set(func(srv *oauthtest.Server) {
		srv.Username = "mallory"
		srv.Email = "alice@example.com"
		srv.GitHubEmails = []map[string]any{{"email": "alice@example.com", "primary": true, "verified": false}}
	})
	require.Equal(t, http.StatusForbidden, signIn(t, handler, srv, provider.ID))

	_, err := dataStore.OAuthIdentity().IdentityByProviderSubject(provider.ID, "4242")
	require.True(t, dataStore.IsErrObjectNotFound(err))

	// With a domain restriction an unverified address is refused too, whatever the provisioning
	changeSettings(t, dataStore, func(settings *portainer.Settings) {
		settings.OAuthProviders[0].OAuthAutoCreateUsers = true
		settings.OAuthProviders[0].AllowedEmailDomains = []string{"example.com"}
	})
	require.Equal(t, http.StatusForbidden, signIn(t, handler, srv, provider.ID))

	// Once GitHub reports the address as verified, the account is the owner's
	srv.Set(func(srv *oauthtest.Server) {
		srv.GitHubEmails = []map[string]any{{"email": "alice@example.com", "primary": true, "verified": true}}
	})
	require.Equal(t, http.StatusOK, signIn(t, handler, srv, provider.ID))
	assert.Equal(t, victim.ID, userOfIdentity(t, dataStore, provider.ID, "4242").ID)
}

func TestValidateOAuth_UsernameMatching(t *testing.T) {
	t.Parallel()

	f := func(existingUsername, oauthUsername string, autoCreateUsers bool, expectedStatus int, expectedUsername string) {
		t.Helper()

		provider := portainer.OAuthProvider{
			ID:                   oauth.LegacyProviderID,
			Kind:                 portainer.OAuthProviderKindCustom,
			ExistingUserMatch:    portainer.OAuthUserMatchUsername,
			OAuthAutoCreateUsers: autoCreateUsers,
		}
		handler, dataStore := newOAuthTestHandler(t, stubOAuthService{info: portainer.OAuthUserInfo{Username: oauthUsername}}, provider)

		existing := &portainer.User{Username: existingUsername, Role: portainer.AdministratorRole}
		createUser(t, dataStore, existing)

		_, cookies := startLogin(t, handler, provider.ID, nil)
		state, _, err := handler.OAuthStates.Create(provider.ID, cookies[0].Value)
		require.NoError(t, err)

		_, status := validate(handler, "code", state, cookies)
		require.Equal(t, expectedStatus, status)

		if expectedStatus != http.StatusOK {
			return
		}

		require.Equal(t, expectedUsername, getUserByUsername(t, dataStore, oauthUsername).Username)
		require.Equal(t, existingUsername, getUser(t, dataStore, existing.ID).Username)
	}

	// ASCII case differences still sign in as the existing user
	f("secure", "SECURE", false, http.StatusOK, "secure")

	// A name stored lowercase still signs in when the IdP sends it with an accented capital
	f("\u00E9ric", "\u00C9ric", false, http.StatusOK, "\u00E9ric")

	// A long s look-alike is a different identity and is not provisioned
	f("secure", "\u017Fecure", false, http.StatusForbidden, "")

	// A kelvin sign look-alike is created as its own user, not stored under the existing name
	f("kate", "\u212Aate", true, http.StatusOK, "\u212Aate")
}

// settingsReader gives the password strength checker the settings of the test store
type settingsReader struct {
	t         *testing.T
	dataStore dataservices.DataStore
}

func (r settingsReader) Settings() (*portainer.Settings, error) {
	return getSettings(r.t, r.dataStore), nil
}
