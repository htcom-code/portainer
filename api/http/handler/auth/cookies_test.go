package auth

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/pkg/libhttp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPassword = "a-long-enough-password"

// newCookieTestHandler returns a handler whose initial administrator has a password
func newCookieTestHandler(t *testing.T, publicURL string) (*Handler, dataservices.DataStore) {
	t.Helper()

	handler, dataStore := newOAuthTestHandler(t, stubOAuthService{}, portainer.OAuthProvider{ID: "sso"})

	hash, err := handler.CryptoService.Hash(testPassword)
	require.NoError(t, err)
	changeUser(t, dataStore, 1, func(user *portainer.User) { user.Password = hash })
	changeSettings(t, dataStore, func(settings *portainer.Settings) { settings.PublicURL = publicURL })

	return handler, dataStore
}

func passwordLogin(t *testing.T, handler *Handler, change func(r *http.Request)) []*http.Cookie {
	t.Helper()

	body, err := json.Marshal(authenticatePayload{Username: "admin", Password: testPassword})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/auth", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	if change != nil {
		change(req)
	}

	rr := httptest.NewRecorder()
	require.Nil(t, handler.authenticate(rr, req))

	return rr.Result().Cookies()
}

func sessionCookies(cookies []*http.Cookie) (live []*http.Cookie, expired []*http.Cookie) {
	for _, cookie := range cookies {
		if cookie.Name != portainer.AuthCookieKey {
			continue
		}

		if cookie.MaxAge < 0 {
			expired = append(expired, cookie)
		} else {
			live = append(live, cookie)
		}
	}

	return live, expired
}

func TestSessionCookie_ScopedToThePublicURL(t *testing.T) {
	t.Parallel()

	// No public URL: the cookie is what it always was
	handler, _ := newCookieTestHandler(t, "")
	live, expired := sessionCookies(passwordLogin(t, handler, nil))
	require.Len(t, live, 1)
	assert.Empty(t, expired)
	assert.Equal(t, "/", live[0].Path)
	assert.False(t, live[0].Secure)
	assert.True(t, live[0].HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, live[0].SameSite)

	// A public URL at the root of a host changes nothing to the path; https makes the cookie Secure
	// whatever the request looks like (the proxy may not say)
	handler, _ = newCookieTestHandler(t, "https://portainer.example.com")
	live, expired = sessionCookies(passwordLogin(t, handler, nil))
	require.Len(t, live, 1)
	assert.Empty(t, expired)
	assert.Equal(t, "/", live[0].Path)
	assert.True(t, live[0].Secure)

	// Under a sub-path the other applications of the host no longer receive the session
	handler, _ = newCookieTestHandler(t, "https://gateway.example.com/portainer")
	live, expired = sessionCookies(passwordLogin(t, handler, nil))
	require.Len(t, live, 1)
	assert.Equal(t, "/portainer", live[0].Path)
	assert.True(t, live[0].Secure)
	assert.True(t, live[0].HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, live[0].SameSite)

	// ...and the cookie a browser still holds from before the public URL was set (Path=/) is removed, so
	// that it has one session, not two
	require.Len(t, expired, 1)
	assert.Equal(t, "/", expired[0].Path)
	assert.Empty(t, expired[0].Value)
}

func TestLogout_RemovesBothGenerationsOfTheSessionCookie(t *testing.T) {
	t.Parallel()

	handler, dataStore := newCookieTestHandler(t, "")
	bouncer := &recordingBouncer{}
	handler.bouncer = bouncer

	// A session opened before the public URL was configured...
	old, _ := sessionCookies(passwordLogin(t, handler, nil))
	require.Len(t, old, 1)

	// ...and one opened after
	changeSettings(t, dataStore, func(settings *portainer.Settings) { settings.PublicURL = "https://gateway.example.com/portainer" })
	current, _ := sessionCookies(passwordLogin(t, handler, nil))
	require.Len(t, current, 1)
	require.NotEqual(t, old[0].Value, current[0].Value)

	// The browser presents both, the narrower path first
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(current[0])
	req.AddCookie(old[0])

	rr := httptest.NewRecorder()
	require.Nil(t, handler.logout(rr, req))

	_, expired := sessionCookies(rr.Result().Cookies())
	paths := []string{}
	for _, cookie := range expired {
		paths = append(paths, cookie.Path)
	}
	assert.ElementsMatch(t, []string{"/", "/portainer"}, paths)

	// Neither token opens anything any more
	assert.ElementsMatch(t, []string{old[0].Value, current[0].Value}, bouncer.revoked)
}

func TestOAuthLoginCookie_ScopedToThePublicURL(t *testing.T) {
	t.Parallel()

	start := func(publicURL string, tlsRequest bool) *http.Cookie {
		t.Helper()

		handler, _ := newCookieTestHandler(t, publicURL)

		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/login?provider=sso", nil)
		if tlsRequest {
			req.TLS = &tls.ConnectionState{}
		}

		rr := httptest.NewRecorder()
		require.Nil(t, handler.oauthLogin(rr, req))
		require.Len(t, rr.Result().Cookies(), 1)

		return rr.Result().Cookies()[0]
	}

	// Sub-path over HTTPS: only the two OAuth endpoints of Portainer receive the login, not the other
	// applications of the host. __Host- would impose Path=/.
	cookie := start("https://gateway.example.com/portainer", false)
	assert.Equal(t, "/portainer/api/auth/oauth", cookie.Path)
	assert.True(t, strings.HasPrefix(cookie.Name, "__Secure-portainer_oauth_login_"), cookie.Name)
	assert.True(t, cookie.Secure)
	assert.True(t, cookie.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)

	// Sub-path over plain HTTP: same path, stated instead of left to the browser, no prefix possible
	cookie = start("http://gateway.example.com/portainer", false)
	assert.Equal(t, "/portainer/api/auth/oauth", cookie.Path)
	assert.True(t, strings.HasPrefix(cookie.Name, "portainer_oauth_login_"), cookie.Name)
	assert.False(t, cookie.Secure)

	// Root of a host over HTTPS: Portainer owns the host, __Host- protects the login from its sibling hosts
	cookie = start("https://portainer.example.com", false)
	assert.Equal(t, "/", cookie.Path)
	assert.True(t, strings.HasPrefix(cookie.Name, "__Host-portainer_oauth_login_"), cookie.Name)
	assert.True(t, cookie.Secure)

	// No public URL: as before it existed
	cookie = start("", true)
	assert.Equal(t, "/", cookie.Path)
	assert.True(t, strings.HasPrefix(cookie.Name, "__Host-"), cookie.Name)

	cookie = start("", false)
	assert.Empty(t, cookie.Path)
	assert.False(t, cookie.Secure)
}

// A login started before the public URL was configured still completes after, and its cookie is removed
func TestOAuthLoginCookie_SurvivesAChangeOfScope(t *testing.T) {
	t.Parallel()

	handler, dataStore := newCookieTestHandler(t, "")

	tlsStart := func() (string, []*http.Cookie) {
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/login?provider=sso", nil)
		req.TLS = &tls.ConnectionState{}

		rr := httptest.NewRecorder()
		require.Nil(t, handler.oauthLogin(rr, req))

		location, err := rr.Result().Location()
		require.NoError(t, err)

		return location.Query().Get("state"), rr.Result().Cookies()
	}

	state, cookies := tlsStart()
	require.True(t, strings.HasPrefix(cookies[0].Name, "__Host-"))

	changeSettings(t, dataStore, func(settings *portainer.Settings) {
		settings.PublicURL = "https://gateway.example.com/portainer"
		settings.OAuthProviders[0].OAuthAutoCreateUsers = true
	})
	handler.OAuthService = stubOAuthService{info: portainer.OAuthUserInfo{Subject: "s", Username: "alice"}}

	rr, status := validate(handler, "code", state, cookies)
	require.Equal(t, http.StatusOK, status)

	var cleared *http.Cookie
	for _, cookie := range rr.Result().Cookies() {
		if cookie.Name == cookies[0].Name {
			cleared = cookie
		}
	}
	require.NotNil(t, cleared)
	assert.Negative(t, cleared.MaxAge)
	assert.Equal(t, "/", cleared.Path, "a cookie is only removed with the path it was set with")
	assert.True(t, cleared.Secure)
}

// X-Forwarded-Proto decides whether cookies are Secure. It is believed from anyone when no proxy is
// declared (what existing deployments behind a proxy rely on), and only from the declared ones otherwise.
func TestForwardedProto_TrustedProxies(t *testing.T) {
	t.Parallel()

	secure := func(trustedProxies string, remoteAddr string, forwardedProto string) bool {
		t.Helper()

		handler, _ := newCookieTestHandler(t, "")

		if trustedProxies != "" {
			var err error
			handler.TrustedProxies, err = libhttp.ParseTrustedProxies(strings.Split(trustedProxies, ","))
			require.NoError(t, err)
		}

		live, _ := sessionCookies(passwordLogin(t, handler, func(r *http.Request) {
			r.RemoteAddr = remoteAddr
			if forwardedProto != "" {
				r.Header.Set("X-Forwarded-Proto", forwardedProto)
			}
		}))
		require.Len(t, live, 1)

		return live[0].Secure
	}

	// No proxy declared
	assert.True(t, secure("", "203.0.113.7:4000", "https"))
	assert.False(t, secure("", "203.0.113.7:4000", "http"))
	assert.False(t, secure("", "203.0.113.7:4000", ""))

	// Proxies declared: the header of anyone else is ignored
	assert.True(t, secure("10.0.0.0/8, 192.168.1.5", "10.1.2.3:4000", "https"))
	assert.True(t, secure("10.0.0.0/8, 192.168.1.5", "192.168.1.5:4000", "https"))
	assert.False(t, secure("10.0.0.0/8, 192.168.1.5", "203.0.113.7:4000", "https"))
	assert.False(t, secure("10.0.0.0/8, 192.168.1.5", "192.168.1.6:4000", "https"))
	assert.False(t, secure("10.0.0.0/8", "10.1.2.3:4000", "http"))
}

// recordingBouncer stands for the request bouncer at logout: nobody is signed in, revocations are recorded
type recordingBouncer struct {
	security.BouncerService
	revoked []string
}

func (b *recordingBouncer) CookieAuthLookup(*http.Request) (*portainer.TokenData, error) {
	return nil, nil
}

func (b *recordingBouncer) RevokeJWT(token string) {
	b.revoked = append(b.revoked, token)
}
