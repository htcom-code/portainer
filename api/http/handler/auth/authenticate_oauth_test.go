package auth

import (
	"context"
	"crypto/tls"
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
	"github.com/portainer/portainer/api/http/handler/settings"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/testhelpers"
	"github.com/portainer/portainer/api/jwt"
	"github.com/portainer/portainer/api/kubernetes/cli"
	"github.com/portainer/portainer/api/oauth"
	"github.com/portainer/portainer/api/oauth/oauthtest"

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

	req := httptest.NewRequest(http.MethodGet, "/auth/oauth/login?provider="+url.QueryEscape(providerID), nil)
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

// startStubLogin starts a login with a handler whose provider is stubbed: there is no provider to go to,
// the state is read from the redirection
func startStubLogin(t *testing.T, handler *Handler, providerID string) (string, []*http.Cookie) {
	t.Helper()

	location, cookies := startLogin(t, handler, providerID, nil)

	return location.Query().Get("state"), cookies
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
	state := query.Get("state")
	assert.NotEmpty(t, state)
	assert.NotEmpty(t, query.Get("nonce"))
	assert.NotEmpty(t, query.Get("code_challenge"))
	assert.Equal(t, "S256", query.Get("code_challenge_method"))
	assert.False(t, query.Has("code_verifier"))

	// The login is handed to the browser sealed, in a cookie of its own
	require.Len(t, cookies, 1)
	assert.Equal(t, "portainer_oauth_login_"+oauth.StateHandle(state), cookies[0].Name)
	assert.True(t, cookies[0].HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, cookies[0].SameSite)
	assert.Equal(t, int(oauth.StateTTL.Seconds()), cookies[0].MaxAge)
	assert.NotContains(t, location.String(), cookies[0].Value, "the cookie is not sent to the provider")
	assert.NotContains(t, cookies[0].Value, state)
	assert.NotContains(t, cookies[0].Name, state)

	// A second tab of the same browser gets its own state and its own cookie: nothing the browser sent is reused
	otherLocation, otherCookies := startLogin(t, handler, provider.ID, cookies)
	require.Len(t, otherCookies, 1)
	assert.NotEqual(t, cookies[0].Name, otherCookies[0].Name)
	assert.NotEqual(t, cookies[0].Value, otherCookies[0].Value)
	assert.NotEqual(t, state, otherLocation.Query().Get("state"))

	// Unknown and missing provider
	handlerErr := handler.oauthLogin(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/auth/oauth/login?provider=unknown", nil))
	require.NotNil(t, handlerErr)
	assert.Equal(t, http.StatusNotFound, handlerErr.StatusCode)

	handlerErr = handler.oauthLogin(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/auth/oauth/login", nil))
	require.NotNil(t, handlerErr)
	assert.Equal(t, http.StatusBadRequest, handlerErr.StatusCode)
}

// The cookie of a login is as narrowly scoped as the server can make it without knowing its public URL
func TestOAuthLogin_CookieScope(t *testing.T) {
	t.Parallel()

	start := func(change func(r *http.Request), forceSecure bool) *http.Cookie {
		t.Helper()

		handler, dataStore := newOAuthTestHandler(t, stubOAuthService{}, portainer.OAuthProvider{ID: "sso"})
		changeSettings(t, dataStore, func(settings *portainer.Settings) { settings.ForceSecureCookies = forceSecure })

		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/login?provider=sso", nil)
		if change != nil {
			change(req)
		}

		rr := httptest.NewRecorder()
		require.Nil(t, handler.oauthLogin(rr, req))
		require.Len(t, rr.Result().Cookies(), 1)

		return rr.Result().Cookies()[0]
	}

	secure := func(name string, cookie *http.Cookie) {
		t.Helper()

		// __Host-: browsers refuse a copy of the cookie set by another host of the site. It imposes Secure and Path=/
		assert.True(t, cookie.Secure, name)
		assert.True(t, strings.HasPrefix(cookie.Name, "__Host-portainer_oauth_login_"), name)
		assert.Equal(t, "/", cookie.Path, name)
		assert.Empty(t, cookie.Domain, name)
		assert.True(t, cookie.HttpOnly, name)
	}

	secure("TLS", start(func(r *http.Request) { r.TLS = &tls.ConnectionState{} }, false))
	secure("TLS terminated by a proxy", start(func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") }, false))
	secure("forced secure cookies", start(nil, true))

	// Plain HTTP: no prefix is possible. Without Path the browser scopes the cookie to the directory of the
	// login endpoint as it sees it, sub-path included, which holds the validate endpoint and nothing else
	plain := start(nil, false)
	assert.False(t, plain.Secure)
	assert.True(t, strings.HasPrefix(plain.Name, "portainer_oauth_login_"))
	assert.Empty(t, plain.Path)
	assert.Empty(t, plain.Domain)
	assert.True(t, plain.HttpOnly)
}

func TestOAuthLogin_BrowserKeepsFewLogins(t *testing.T) {
	t.Parallel()

	handler, _ := newOAuthTestHandler(t, stubOAuthService{}, portainer.OAuthProvider{ID: "sso"})

	var jar []*http.Cookie

	for range maxLoginsPerBrowser {
		_, cookies := startLogin(t, handler, "sso", jar)
		require.Len(t, cookies, 1, "nothing is expired while the browser holds few logins")
		jar = append(jar, cookies...)
	}

	// One more: the oldest is expired
	_, cookies := startLogin(t, handler, "sso", jar)
	require.Len(t, cookies, 2)

	expired := cookies[0]
	assert.Equal(t, jar[0].Name, expired.Name)
	assert.Negative(t, expired.MaxAge)

	// A cookie that this server did not seal is expired too, whatever it holds
	planted := &http.Cookie{Name: "portainer_oauth_login_0123456789abcdef", Value: strings.Repeat("A", 64)}
	_, cookies = startLogin(t, handler, "sso", []*http.Cookie{planted})
	require.Len(t, cookies, 2)
	assert.Equal(t, planted.Name, cookies[0].Name)
	assert.Negative(t, cookies[0].MaxAge)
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

	// The cookie of the login is of no use any more and is expired
	var cleared *http.Cookie
	for _, cookie := range rr.Result().Cookies() {
		if cookie.Name == cookies[0].Name {
			cleared = cookie
		}
	}
	require.NotNil(t, cleared)
	assert.Negative(t, cleared.MaxAge)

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

	// Another browser, with a login of its own in flight
	_, _, victimCookies := begin()

	// A state presented without the cookie of the browser that started the login
	code, state, cookies := begin()
	_, status = validate(handler, code, state, nil)
	assert.Equal(t, http.StatusForbidden, status)

	// A state presented by another browser (login CSRF: an attacker hands over their own code and state).
	// The victim's browser holds the cookie of its own login, not the one of the attacker's state.
	_, status = validate(handler, code, state, victimCookies)
	assert.Equal(t, http.StatusForbidden, status)

	// ...even when the cookie of the victim is presented under the name of the attacker's state
	renamed := *victimCookies[0]
	renamed.Name = cookies[0].Name
	_, status = validate(handler, code, state, []*http.Cookie{&renamed})
	assert.Equal(t, http.StatusForbidden, status)

	// A cookie that was not sealed by this server
	forged := *cookies[0]
	forged.Value = strings.Repeat("A", len(forged.Value))
	_, status = validate(handler, code, state, []*http.Cookie{&forged})
	assert.Equal(t, http.StatusForbidden, status)

	// None of these attempts spent the login of its owner
	_, status = validate(handler, code, state, cookies)
	require.Equal(t, http.StatusOK, status)

	// Replay: a state works once
	code, state, cookies = begin()
	_, status = validate(handler, code, state, cookies)
	require.Equal(t, http.StatusOK, status)
	_, status = validate(handler, code, state, cookies)
	assert.Equal(t, http.StatusForbidden, status)

	// The successful logins all were the same identity: one user was created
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

// Issue #9 in the order that matters to an attacker: whoever signs in first at a provider that creates
// users, under the name someone will have at a provider that matches users by name, must not end up
// sharing an account with that person.
func TestValidateOAuth_NameTakenAtAnotherProviderIsNotMatched(t *testing.T) {
	t.Parallel()

	f := func(name string, match portainer.OAuthUserMatch, attacker, victim portainer.OAuthUserInfo) {
		t.Helper()

		// "default" is the provider converted from the single configuration; "open" creates users
		matching := portainer.OAuthProvider{ID: "default", Kind: portainer.OAuthProviderKindCustom, ExistingUserMatch: match, OAuthAutoCreateUsers: true}
		open := portainer.OAuthProvider{ID: "open", Kind: portainer.OAuthProviderKindCustom, OAuthAutoCreateUsers: true}
		handler, dataStore := newOAuthTestHandler(t, stubOAuthService{}, matching, open)

		login := func(providerID string, info portainer.OAuthUserInfo) *portainer.User {
			handler.OAuthService = stubOAuthService{info: info}

			state, cookies := startStubLogin(t, handler, providerID)
			_, status := validate(handler, "code", state, cookies)
			require.Equal(t, http.StatusOK, status, name)

			return userOfIdentity(t, dataStore, providerID, info.Subject)
		}

		attackerUser := login("open", attacker)
		victimUser := login("default", victim)

		assert.NotEqual(t, attackerUser.ID, victimUser.ID, name)
		assert.Equal(t, attacker.Username, attackerUser.Username, name)

		// Both keep landing in their own account
		assert.Equal(t, attackerUser.ID, login("open", attacker).ID, name)
		assert.Equal(t, victimUser.ID, login("default", victim).ID, name)

		// The attacker's account has the one link it was created with
		identities, err := dataStore.OAuthIdentity().IdentitiesByUserID(attackerUser.ID)
		require.NoError(t, err)
		assert.Len(t, identities, 1, name)
	}

	f("username matching",
		portainer.OAuthUserMatchUsername,
		portainer.OAuthUserInfo{Subject: "attacker", Username: "bob"},
		portainer.OAuthUserInfo{Subject: "bob-at-the-company", Username: "bob"},
	)

	// The attacker's provider vouches for nothing: the address is only a name there
	f("verified e-mail matching",
		portainer.OAuthUserMatchVerifiedEmail,
		portainer.OAuthUserInfo{Subject: "attacker", Username: "bob@example.com"},
		portainer.OAuthUserInfo{Subject: "bob-at-the-company", Username: "bob@example.com", Email: "bob@example.com", EmailVerified: true},
	)
}

func TestValidateOAuth_ExistingUserMatching(t *testing.T) {
	t.Parallel()

	f := func(name string, match portainer.OAuthUserMatch, info portainer.OAuthUserInfo, autoCreate bool, expectedStatus int, expectVictim bool) {
		t.Helper()

		provider := portainer.OAuthProvider{ID: "sso", Kind: portainer.OAuthProviderKindCustom, ExistingUserMatch: match, OAuthAutoCreateUsers: autoCreate}
		handler, dataStore := newOAuthTestHandler(t, stubOAuthService{info: info}, provider)

		victim := &portainer.User{Username: "alice@example.com", Role: portainer.AdministratorRole}
		createUser(t, dataStore, victim)

		state, cookies := startStubLogin(t, handler, provider.ID)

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

func TestValidateOAuth_AdministratorIsNotMatchedByName(t *testing.T) {
	t.Parallel()

	f := func(kind portainer.OAuthProviderKind, match portainer.OAuthUserMatch, role portainer.UserRole, expectedStatus int) {
		t.Helper()

		info := portainer.OAuthUserInfo{Subject: "s1", Username: "alice@example.com", Email: "alice@example.com", EmailVerified: true}
		provider := portainer.OAuthProvider{ID: "sso", Kind: kind, ExistingUserMatch: match}
		handler, dataStore := newOAuthTestHandler(t, stubOAuthService{info: info}, provider)

		user := &portainer.User{Username: "alice@example.com", Role: role}
		createUser(t, dataStore, user)

		state, cookies := startStubLogin(t, handler, provider.ID)

		_, status := validate(handler, "code", state, cookies)
		require.Equal(t, expectedStatus, status, "%s %s %d", kind, match, role)

		if expectedStatus == http.StatusOK {
			assert.Equal(t, user.ID, userOfIdentity(t, dataStore, provider.ID, info.Subject).ID)

			return
		}

		_, err := dataStore.OAuthIdentity().IdentityByProviderSubject(provider.ID, info.Subject)
		require.True(t, dataStore.IsErrObjectNotFound(err))
	}

	for _, kind := range []portainer.OAuthProviderKind{portainer.OAuthProviderKindGoogle, portainer.OAuthProviderKindGitHub, portainer.OAuthProviderKindMicrosoft} {
		f(kind, portainer.OAuthUserMatchUsername, portainer.AdministratorRole, http.StatusForbidden)
		f(kind, portainer.OAuthUserMatchUsername, portainer.StandardUserRole, http.StatusOK)
		// the provider vouches for the address
		f(kind, portainer.OAuthUserMatchVerifiedEmail, portainer.AdministratorRole, http.StatusOK)
	}

	// The converted single configuration finds its administrators by name
	f(portainer.OAuthProviderKindCustom, portainer.OAuthUserMatchUsername, portainer.AdministratorRole, http.StatusOK)
}

func TestValidateOAuth_LinkedAccountIsNotTakenByAnotherSubject(t *testing.T) {
	t.Parallel()

	provider := portainer.OAuthProvider{ID: "sso", Kind: portainer.OAuthProviderKindCustom, ExistingUserMatch: portainer.OAuthUserMatchUsername}
	handler, dataStore := newOAuthTestHandler(t, stubOAuthService{}, provider)

	createUser(t, dataStore, &portainer.User{Username: "alice", Role: portainer.AdministratorRole})

	login := func(subject string) int {
		handler.OAuthService = stubOAuthService{info: portainer.OAuthUserInfo{Subject: subject, Username: "alice"}}

		state, cookies := startStubLogin(t, handler, provider.ID)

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

func TestValidateOAuth_AllowedGitHubOrganizations(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	provider := srv.Provider(portainer.OAuthProviderKindGitHub)
	provider.OAuthAutoCreateUsers = true
	provider.AllowedGitHubOrganizations = []string{"my-company"}
	handler, dataStore := newOAuthTestHandler(t, oauth.NewService(), provider)

	memberships := func(memberships map[string]string) {
		srv.Set(func(srv *oauthtest.Server) { srv.GitHubMemberships = memberships })
	}

	// Not a member: refused, and no user is created
	memberships(map[string]string{"other": "active"})
	require.Equal(t, http.StatusForbidden, signIn(t, handler, srv, provider.ID))

	// Invited, not a member yet
	memberships(map[string]string{"my-company": "pending"})
	require.Equal(t, http.StatusForbidden, signIn(t, handler, srv, provider.ID))
	require.Len(t, getUsers(t, dataStore), 1)

	// An active member gets a standard user
	memberships(map[string]string{"my-company": "active"})
	require.Equal(t, http.StatusOK, signIn(t, handler, srv, provider.ID))
	require.Equal(t, portainer.StandardUserRole, userOfIdentity(t, dataStore, provider.ID, "4242").Role)

	// GitHub does not answer: nobody gets in
	memberships(map[string]string{"my-company": "500"})
	require.NotEqual(t, http.StatusOK, signIn(t, handler, srv, provider.ID))

	// A linked account that left the organization is refused as well
	memberships(nil)
	require.Equal(t, http.StatusForbidden, signIn(t, handler, srv, provider.ID))
	require.Len(t, getUsers(t, dataStore), 2)
}

func TestValidateOAuth_RequireApproval(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	provider := srv.Provider(portainer.OAuthProviderKindCustom)
	provider.OAuthAutoCreateUsers = true
	provider.RequireApproval = true
	handler, dataStore := newOAuthTestHandler(t, oauth.NewService(), provider)

	// The first sign-in creates the user, and leaves it waiting however often it is tried
	for range 2 {
		require.Equal(t, http.StatusForbidden, signIn(t, handler, srv, provider.ID))
		require.Len(t, getUsers(t, dataStore), 2)
	}

	user := userOfIdentity(t, dataStore, provider.ID, "test-oauth-user")
	require.True(t, user.PendingApproval)

	user.PendingApproval = false
	require.NoError(t, dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return tx.User().Update(user.ID, user)
	}))
	require.Equal(t, http.StatusOK, signIn(t, handler, srv, provider.ID))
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

		state, cookies := startStubLogin(t, handler, provider.ID)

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

type stubFileService struct {
	portainer.FileService
}

func (stubFileService) DeleteTLSFiles(folder string) error { return nil }

// The path recommended for a provider converted from the single configuration: add its issuer, so that
// its id_token is verified. The subject of every account changes from the user identifier to "sub"; the
// links are dropped with the edit and the users are found again by name, as on their first login after the
// upgrade. They are neither locked out nor given a second account.
func TestValidateOAuth_AddingAnIssuerToTheConvertedProviderKeepsItsUsers(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	converted := srv.Provider(portainer.OAuthProviderKindCustom)
	converted.ID = oauth.LegacyProviderID
	converted.Name = "OAuth"
	converted.ExistingUserMatch = portainer.OAuthUserMatchUsername

	handler, dataStore := newOAuthTestHandler(t, oauth.NewService(), converted)

	// A user from before the upgrade, with what it was given since
	alice := &portainer.User{Username: "test-oauth-user", Role: portainer.AdministratorRole}
	createUser(t, dataStore, alice)

	require.Equal(t, http.StatusOK, signIn(t, handler, srv, converted.ID))
	require.Equal(t, alice.ID, userOfIdentity(t, dataStore, converted.ID, "test-oauth-user").ID)

	// The administrator adds the issuer through the settings API, without resending the secret
	withIssuer := converted
	withIssuer.Issuer = srv.URL
	withIssuer.ClientSecret = ""

	body, err := json.Marshal(map[string]any{"OAuthProviders": []portainer.OAuthProvider{withIssuer}})
	require.NoError(t, err)

	settingsHandler := settings.NewHandler(testhelpers.NewTestRequestBouncer())
	settingsHandler.DataStore = dataStore
	settingsHandler.FileService = stubFileService{}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/settings", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	settingsHandler.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	_, err = dataStore.OAuthIdentity().IdentityByProviderSubject(converted.ID, "test-oauth-user")
	require.True(t, dataStore.IsErrObjectNotFound(err), "the link that named the account by its username is gone")

	// Same person, now identified by the verified id_token: same account
	require.Equal(t, http.StatusOK, signIn(t, handler, srv, converted.ID))
	assert.Equal(t, alice.ID, userOfIdentity(t, dataStore, converted.ID, "subject-1").ID)
	assert.Len(t, getUsers(t, dataStore), 2)

	// And from then on by that link, whatever the name becomes
	srv.Set(func(srv *oauthtest.Server) { srv.Username = "renamed" })
	require.Equal(t, http.StatusOK, signIn(t, handler, srv, converted.ID))
	assert.Equal(t, alice.ID, userOfIdentity(t, dataStore, converted.ID, "subject-1").ID)
}
