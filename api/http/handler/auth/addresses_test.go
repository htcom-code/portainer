package auth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/proxy/factory/kubernetes"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/pkg/libhttp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Portainer published by a gateway under a sub-path stays reachable at its own address. These tests drive
// a handler through both, with a browser cookie jar, the way requests arrive in each case.

const (
	gatewayAddress     = "https://gateway.example.com/portainer"
	directHTTPSAddress = "https://10.0.0.5:9443"
	directHTTPAddress  = "http://10.0.0.5:9000"
	// Portainer's own address on the machine the gateway runs on: same host name, another port
	sameHostAddress = "https://gateway.example.com:9443"
)

// site plays the network in front of a handler: the gateway strips its prefix, keeps the Host and says
// the request was https; a direct request reaches the listener as it is.
type site struct {
	t       *testing.T
	handler *Handler
	bouncer *security.RequestBouncer
	// rewriteHost is the Host a gateway that does not forward the public host sends instead
	rewriteHost string
}

func newSite(t *testing.T, publicURL string) (*site, dataservices.DataStore) {
	t.Helper()

	handler, dataStore := newCookieTestHandler(t, publicURL)

	bouncer := security.NewRequestBouncer(context.Background(), dataStore, handler.JWTService, nil)
	handler.bouncer = bouncer
	handler.KubernetesTokenCacheManager = kubernetes.NewTokenCacheManager()

	return &site{t: t, handler: handler, bouncer: bouncer}, dataStore
}

func (s *site) RoundTrip(req *http.Request) (*http.Response, error) {
	path := req.URL.Path
	viaGateway := req.URL.Host == "gateway.example.com"

	rr := httptest.NewRecorder()

	if viaGateway && !strings.HasPrefix(path, "/portainer/") {
		// another application of the gateway
		rr.WriteHeader(http.StatusNotFound)
		return rr.Result(), nil
	}

	target := strings.TrimPrefix(path, "/portainer")
	if req.URL.RawQuery != "" {
		target += "?" + req.URL.RawQuery
	}

	inner := httptest.NewRequest(req.Method, target, req.Body)
	inner.Header = req.Header.Clone()
	inner.Host = req.URL.Host
	inner.RemoteAddr = "203.0.113.9:40000"

	switch {
	case viaGateway:
		inner.RemoteAddr = "10.0.0.1:40000"
		inner.Header.Set("X-Forwarded-Proto", "https")
		if s.rewriteHost != "" {
			inner.Host = s.rewriteHost
			inner.Header.Set("X-Forwarded-Host", req.URL.Host)
		}
	case req.URL.Scheme == "https":
		inner.TLS = &tls.ConnectionState{}
	}

	switch req.Method + " " + inner.URL.Path {
	case "POST /api/auth":
		if err := s.handler.authenticate(rr, inner); err != nil {
			rr.WriteHeader(err.StatusCode)
		}
	case "POST /api/auth/logout":
		if err := s.handler.logout(rr, inner); err != nil {
			rr.WriteHeader(err.StatusCode)
		}
	case "GET /api/users/me":
		// what every authenticated route does first
		tokenData, err := s.bouncer.CookieAuthLookup(inner)
		if err != nil || tokenData == nil {
			rr.WriteHeader(http.StatusUnauthorized)
		} else {
			_, _ = rr.WriteString(tokenData.Username)
		}
	case "GET /api/auth/oauth/login":
		if err := s.handler.oauthLogin(rr, inner); err != nil {
			rr.WriteHeader(err.StatusCode)
		}
	default:
		rr.WriteHeader(http.StatusNotFound)
	}

	resp := rr.Result()
	resp.Request = req

	return resp, nil
}

// browser is a browser profile: one cookie jar, whatever the address
type browser struct {
	t      *testing.T
	client *http.Client
	jar    *cookiejar.Jar
}

func newBrowser(t *testing.T, s *site) *browser {
	t.Helper()

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)

	return &browser{t: t, jar: jar, client: &http.Client{
		Transport:     s,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (b *browser) do(method, address, path, body string) (int, string) {
	b.t.Helper()

	req, err := http.NewRequest(method, address+path, strings.NewReader(body))
	require.NoError(b.t, err)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := b.client.Do(req)
	require.NoError(b.t, err)
	defer func() { _ = resp.Body.Close() }()

	content, err := io.ReadAll(resp.Body)
	require.NoError(b.t, err)

	return resp.StatusCode, string(content)
}

func (b *browser) login(address string) int {
	b.t.Helper()

	body, err := json.Marshal(authenticatePayload{Username: "admin", Password: testPassword})
	require.NoError(b.t, err)

	status, _ := b.do(http.MethodPost, address, "/api/auth", string(body))

	return status
}

// signedIn tells whether the browser has a session at an address: an authenticated request succeeds
func (b *browser) signedIn(address string) bool {
	b.t.Helper()

	status, _ := b.do(http.MethodGet, address, "/api/users/me", "")

	return status == http.StatusOK
}

func (b *browser) logout(address string) int {
	b.t.Helper()

	status, _ := b.do(http.MethodPost, address, "/api/auth/logout", "")

	return status
}

// cookiesSentTo lists the names of the cookies the browser would send to a URL
func (b *browser) cookiesSentTo(rawURL string) []string {
	b.t.Helper()

	u, err := url.Parse(rawURL)
	require.NoError(b.t, err)

	names := []string{}
	for _, cookie := range b.jar.Cookies(u) {
		names = append(names, cookie.Name)
	}

	return names
}

// The reason for the public URL: through the gateway, the other applications of the host do not get the session
func TestAddresses_ThroughTheGateway(t *testing.T) {
	t.Parallel()

	s, _ := newSite(t, gatewayAddress)
	b := newBrowser(t, s)

	require.False(t, b.signedIn(gatewayAddress))
	require.Equal(t, http.StatusOK, b.login(gatewayAddress))
	assert.True(t, b.signedIn(gatewayAddress))

	assert.Equal(t, []string{portainer.AuthCookieKey}, b.cookiesSentTo(gatewayAddress+"/api/users/me"))
	assert.Empty(t, b.cookiesSentTo("https://gateway.example.com/other/"), "another application of the host")
	assert.Empty(t, b.cookiesSentTo("https://gateway.example.com/portainer-two/"), "a path that only starts alike")
	assert.Empty(t, b.cookiesSentTo("http://gateway.example.com/portainer/"), "plain http: the cookie is Secure")

	require.Equal(t, http.StatusNoContent, b.logout(gatewayAddress))
	assert.False(t, b.signedIn(gatewayAddress))
	assert.Empty(t, b.cookiesSentTo(gatewayAddress+"/api/users/me"))
}

// Portainer's own address keeps working next to the gateway: with a cookie scoped to the public path, a
// login there succeeded and the session was never sent back.
func TestAddresses_DirectAccessNextToTheGateway(t *testing.T) {
	t.Parallel()

	for _, address := range []string{directHTTPSAddress, directHTTPAddress} {
		s, _ := newSite(t, gatewayAddress)
		b := newBrowser(t, s)

		require.Equal(t, http.StatusOK, b.login(address), address)
		assert.True(t, b.signedIn(address), "the session cookie comes back at %s", address)
		assert.Equal(t, []string{portainer.AuthCookieKey}, b.cookiesSentTo(address+"/api/users/me"), address)

		require.Equal(t, http.StatusNoContent, b.logout(address), address)
		assert.False(t, b.signedIn(address), address)
		assert.Empty(t, b.cookiesSentTo(address+"/api/users/me"), address)
	}
}

// A public URL that is wrong must not lock anyone out, the administrator who has to correct it least of all
func TestAddresses_MistypedPublicURL(t *testing.T) {
	t.Parallel()

	for _, publicURL := range []string{
		"https://gatewy.example.com/portainer",       // host
		"https://gateway.example.com:8443/portainer", // port
		"https://gateway.example.com/portainre",      // path: cannot be told from the request, see below
	} {
		s, _ := newSite(t, publicURL)

		for _, address := range []string{directHTTPSAddress, directHTTPAddress} {
			b := newBrowser(t, s)

			require.Equal(t, http.StatusOK, b.login(address), "%s at %s", publicURL, address)
			assert.True(t, b.signedIn(address), "%s at %s", publicURL, address)
			require.Equal(t, http.StatusNoContent, b.logout(address))
			assert.False(t, b.signedIn(address), "%s at %s", publicURL, address)
		}

		// Through the gateway a wrong host or port is noticed and the session works, host-wide
		if !strings.HasSuffix(publicURL, "/portainre") {
			b := newBrowser(t, s)

			require.Equal(t, http.StatusOK, b.login(gatewayAddress), publicURL)
			assert.True(t, b.signedIn(gatewayAddress), publicURL)
			require.Equal(t, http.StatusNoContent, b.logout(gatewayAddress))
			assert.False(t, b.signedIn(gatewayAddress), publicURL)
		}
	}
}

// Cookies ignore ports: the gateway and Portainer's own address on the same host name share a jar.
func TestAddresses_SameHostNameAnotherPort(t *testing.T) {
	t.Parallel()

	s, _ := newSite(t, gatewayAddress)
	b := newBrowser(t, s)

	// Signed in at Portainer's own address, then through the gateway: neither login damages the other
	require.Equal(t, http.StatusOK, b.login(sameHostAddress))
	require.Equal(t, http.StatusOK, b.login(gatewayAddress))
	assert.True(t, b.signedIn(sameHostAddress))
	assert.True(t, b.signedIn(gatewayAddress))

	require.Equal(t, http.StatusOK, b.login(sameHostAddress))
	assert.True(t, b.signedIn(gatewayAddress))

	// A logout at Portainer's own address ends that session only
	require.Equal(t, http.StatusNoContent, b.logout(sameHostAddress))
	assert.False(t, b.signedIn(sameHostAddress))
	assert.True(t, b.signedIn(gatewayAddress))

	// A logout through the gateway ends what the browser sends there, which includes the host-wide
	// session: left alone, it would keep the user signed in at the gateway after the logout
	require.Equal(t, http.StatusOK, b.login(sameHostAddress))
	require.Equal(t, http.StatusNoContent, b.logout(gatewayAddress))
	assert.False(t, b.signedIn(gatewayAddress))
	assert.False(t, b.signedIn(sameHostAddress))
}

// A browser signed in before the public URL was set keeps its session, and can end it
func TestAddresses_SessionFromBeforeThePublicURL(t *testing.T) {
	t.Parallel()

	s, dataStore := newSite(t, "")
	b := newBrowser(t, s)

	require.Equal(t, http.StatusOK, b.login(gatewayAddress))
	assert.Equal(t, []string{portainer.AuthCookieKey}, b.cookiesSentTo("https://gateway.example.com/other/"), "host-wide before the setting")

	changeSettings(t, dataStore, func(settings *portainer.Settings) { settings.PublicURL = gatewayAddress })
	assert.True(t, b.signedIn(gatewayAddress))

	// Logging in again: the new, narrower session is the one used
	require.Equal(t, http.StatusOK, b.login(gatewayAddress))
	assert.True(t, b.signedIn(gatewayAddress))

	require.Equal(t, http.StatusNoContent, b.logout(gatewayAddress))
	assert.False(t, b.signedIn(gatewayAddress))
	assert.Empty(t, b.cookiesSentTo("https://gateway.example.com/other/"), "the logout removed the old cookie too")
}

// Clearing the public URL, or moving it, leaves the cookie of the old path in browsers that were signed in.
// After a logout that cookie is dead but still sent, and first: it must not hide the next session.
func TestAddresses_PublicURLRemovedOrMovedWhileSignedIn(t *testing.T) {
	t.Parallel()

	for _, newPublicURL := range []string{"", "https://gateway.example.com"} {
		s, dataStore := newSite(t, gatewayAddress)
		b := newBrowser(t, s)

		require.Equal(t, http.StatusOK, b.login(gatewayAddress))
		require.True(t, b.signedIn(gatewayAddress))

		changeSettings(t, dataStore, func(settings *portainer.Settings) { settings.PublicURL = newPublicURL })
		assert.True(t, b.signedIn(gatewayAddress), "the session survives the change (%q)", newPublicURL)

		// The logout cannot remove the cookie of the old path: it no longer knows that path
		require.Equal(t, http.StatusNoContent, b.logout(gatewayAddress))
		assert.False(t, b.signedIn(gatewayAddress))
		assert.Equal(t, []string{portainer.AuthCookieKey}, b.cookiesSentTo(gatewayAddress+"/api/users/me"), "the dead cookie is still in the browser")

		require.Equal(t, http.StatusOK, b.login(gatewayAddress))
		assert.Len(t, b.cookiesSentTo(gatewayAddress+"/api/users/me"), 2)
		assert.True(t, b.signedIn(gatewayAddress), "the new session is found behind the dead cookie (%q)", newPublicURL)

		require.Equal(t, http.StatusNoContent, b.logout(gatewayAddress))
		assert.False(t, b.signedIn(gatewayAddress))
	}
}

// A gateway that sends another Host is not recognised unless it is a trusted proxy saying which host it
// was asked for. Unrecognised, sessions still work: the cookie is the one of a direct access.
func TestAddresses_GatewayThatRewritesHost(t *testing.T) {
	t.Parallel()

	s, _ := newSite(t, gatewayAddress)
	s.rewriteHost = "portainer.internal:9000"

	b := newBrowser(t, s)
	require.Equal(t, http.StatusOK, b.login(gatewayAddress))
	assert.True(t, b.signedIn(gatewayAddress))
	assert.Equal(t, []string{portainer.AuthCookieKey}, b.cookiesSentTo("https://gateway.example.com/other/"), "wider, but it works")
	require.Equal(t, http.StatusNoContent, b.logout(gatewayAddress))
	assert.False(t, b.signedIn(gatewayAddress))

	// Declared as trusted proxy, its X-Forwarded-Host is believed
	var err error
	s.handler.TrustedProxies, err = libhttp.ParseTrustedProxies([]string{"10.0.0.0/24"})
	require.NoError(t, err)

	b = newBrowser(t, s)
	require.Equal(t, http.StatusOK, b.login(gatewayAddress))
	assert.True(t, b.signedIn(gatewayAddress))
	assert.Empty(t, b.cookiesSentTo("https://gateway.example.com/other/"))

	// ...and nobody else's: a direct request cannot talk itself into the public scope
	s.rewriteHost = ""
	direct := httptest.NewRequest(http.MethodGet, "/api/auth", nil)
	direct.Host = "10.0.0.5:9443"
	direct.RemoteAddr = "203.0.113.9:40000"
	direct.Header.Set("X-Forwarded-Host", "gateway.example.com")
	assert.False(t, s.handler.throughPublicURL(direct, getSettings(t, s.handler.DataStore)))
}

// The cookie of an OAuth login follows the same rule: at Portainer's own address the public path does not exist
func TestAddresses_OAuthLoginCookie(t *testing.T) {
	t.Parallel()

	s, _ := newSite(t, gatewayAddress)

	b := newBrowser(t, s)
	status, _ := b.do(http.MethodGet, gatewayAddress, "/api/auth/oauth/login?provider=sso", "")
	require.Equal(t, http.StatusFound, status)
	require.Len(t, b.cookiesSentTo(gatewayAddress+"/api/auth/oauth/validate"), 1)
	assert.Empty(t, b.cookiesSentTo("https://gateway.example.com/other/"))
	assert.Empty(t, b.cookiesSentTo(gatewayAddress+"/api/users/me"))

	for _, address := range []string{directHTTPSAddress, directHTTPAddress} {
		b = newBrowser(t, s)
		status, _ = b.do(http.MethodGet, address, "/api/auth/oauth/login?provider=sso", "")
		require.Equal(t, http.StatusFound, status, address)
		assert.Len(t, b.cookiesSentTo(address+"/api/auth/oauth/validate"), 1, "the login cookie comes back at %s", address)
	}
}
