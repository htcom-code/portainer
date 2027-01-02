package mcpoauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/mcpoauth"

	"github.com/modelcontextprotocol/go-sdk/auth"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Discovery as the go-sdk client does it, at the root of a host and behind a
// gateway that serves Portainer under a sub-path.
func TestDiscovery(t *testing.T) {
	t.Parallel()

	for name, subPath := range map[string]string{"at the root": "", "under a sub-path": "/portainer"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s := newServer(t, subPath)

			// A request without credential is told where to look.
			r := s.mcpCall(toolsList)
			require.Equal(t, http.StatusUnauthorized, r.status)

			challenges, err := oauthex.ParseWWWAuthenticate(r.header.Values("WWW-Authenticate"))
			require.NoError(t, err)
			require.Len(t, challenges, 1)
			assert.Equal(t, "bearer", strings.ToLower(challenges[0].Scheme))
			assert.Equal(t, "mcp:read mcp:write", challenges[0].Params["scope"])
			assert.Empty(t, challenges[0].Params["error"], "no token is not an error")

			pointer := challenges[0].Params["resource_metadata"]
			assert.Equal(t, s.resource()+"/.well-known/oauth-protected-resource", pointer)

			// The pointer, and the address a client derives without it.
			for _, address := range []string{pointer, s.url + "/.well-known/oauth-protected-resource" + subPath + "/api/mcp"} {
				prm, err := oauthex.GetProtectedResourceMetadata(t.Context(), address, s.resource(), http.DefaultClient)
				require.NoError(t, err, address)
				assert.Equal(t, []string{s.issuer()}, prm.AuthorizationServers)
				assert.Equal(t, []string{"mcp:read", "mcp:write"}, prm.ScopesSupported)
			}

			// The client finds the server metadata by itself.
			metadata, err := auth.GetAuthServerMetadata(t.Context(), s.issuer(), http.DefaultClient)
			require.NoError(t, err)
			require.NotNil(t, metadata)
			assert.Equal(t, s.issuer(), metadata.Issuer)
			assert.Equal(t, s.issuer()+"/authorize", metadata.AuthorizationEndpoint)
			assert.Equal(t, s.issuer()+"/token", metadata.TokenEndpoint)
			assert.Empty(t, metadata.RegistrationEndpoint)

			// Every address a client may try, in the order of the specification.
			for _, address := range []string{
				s.url + "/.well-known/oauth-authorization-server" + subPath + "/api/oauth",
				s.url + "/.well-known/openid-configuration" + subPath + "/api/oauth",
				s.issuer() + "/.well-known/openid-configuration",
				s.issuer() + "/.well-known/oauth-authorization-server",
			} {
				r := s.get(address)
				require.Equal(t, http.StatusOK, r.status, address)
				assert.Equal(t, "application/json", r.header.Get("Content-Type"), address)
				assert.Equal(t, "*", r.header.Get("Access-Control-Allow-Origin"), address)

				var document map[string]any
				r.json(t, &document)
				assert.Equal(t, s.issuer(), document["issuer"], address)
				assert.Equal(t, []any{"S256"}, document["code_challenge_methods_supported"], address)
				assert.Equal(t, []any{"none"}, document["token_endpoint_auth_methods_supported"], address)
				assert.Equal(t, true, document["client_id_metadata_document_supported"], address)
				assert.Equal(t, true, document["authorization_response_iss_parameter_supported"], address)
				assert.NotContains(t, document, "registration_endpoint", address)
			}

			// Nothing else is answered under the well-known names.
			for _, address := range []string{
				s.url + "/.well-known/oauth-authorization-server",
				s.url + "/.well-known/oauth-authorization-server/other/api/oauth",
				s.url + "/.well-known/oauth-protected-resource" + subPath + "/api",
				s.url + "/.well-known/openid-configuration",
			} {
				assert.Equal(t, http.StatusNotFound, s.get(address).status, address)
			}
		})
	}
}

// While the authorization server is off, nothing gives it away, and API keys
// work as before.
func TestDisabled(t *testing.T) {
	t.Parallel()

	s := newServer(t, "")
	issued := s.signIn(s.aliceJWT, false)
	require.True(t, s.accepted(issued.AccessToken))

	s.settings(func(cfg *portainer.Settings) { cfg.MCPSettings.OAuth.Enabled = false })

	for _, address := range []string{
		s.issuer() + "/.well-known/openid-configuration",
		s.issuer() + "/.well-known/oauth-authorization-server",
		s.url + "/.well-known/oauth-authorization-server/api/oauth",
		s.resource() + "/.well-known/oauth-protected-resource",
		s.url + "/.well-known/oauth-protected-resource/api/mcp",
		s.issuer() + "/authorize?" + s.authorizeParams().Encode(),
	} {
		assert.Equal(t, http.StatusNotFound, s.get(address).status, address)
	}

	assert.Equal(t, http.StatusNotFound, s.refresh(issued.RefreshToken).status)
	assert.Equal(t, http.StatusNotFound, s.postForm(s.issuer()+"/revoke", url.Values{"token": {issued.AccessToken}}).status)

	r := s.mcpCall(toolsList)
	assert.Equal(t, http.StatusUnauthorized, r.status)
	assert.Empty(t, r.header.Values("WWW-Authenticate"), "no challenge while OAuth is off")

	assert.False(t, s.accepted(issued.AccessToken))
	assert.Equal(t, http.StatusOK, s.mcpCall(toolsList, header("X-API-KEY", s.aliceKey)).status, "API keys keep working")

	// Switched on again, the grant made before is still there.
	s.settings(func(cfg *portainer.Settings) { cfg.MCPSettings.OAuth.Enabled = true })
	assert.True(t, s.accepted(issued.AccessToken))
	assert.Equal(t, http.StatusOK, s.mcpCall(toolsList, header("X-API-KEY", s.aliceKey)).status)
}

// A real MCP client signs in: the go-sdk client discovers the server from
// the 401, runs the authorization code flow with PKCE and the resource
// indicator, checks the issuer of the answer, and calls a tool. The test
// only plays the user in the browser.
func TestSDKClientSignsIn(t *testing.T) {
	t.Parallel()

	for name, subPath := range map[string]string{"at the root": "", "under a sub-path": "/portainer"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s := newServer(t, subPath)

			var asked url.Values

			oauthHandler, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
				PreregisteredClient: &oauthex.ClientCredentials{ClientID: clientID},
				RedirectURL:         redirectURI,
				RequestRefreshToken: true,
				AuthorizationCodeFetcher: func(_ context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
					u, err := url.Parse(args.URL)
					if err != nil {
						return nil, err
					}

					asked = u.Query()

					r := s.get(args.URL)
					if r.status != http.StatusFound {
						return nil, errors.New("authorization request refused: " + string(r.body))
					}

					_, query, _ := strings.Cut(r.header.Get("Location"), "?")

					values, err := url.ParseQuery(query)
					if err != nil {
						return nil, err
					}

					result := s.decide(values.Get("request"), s.aliceJWT, true, false)

					return &auth.AuthorizationResult{Code: result.Get("code"), State: result.Get("state"), Iss: result.Get("iss")}, nil
				},
			})
			require.NoError(t, err)

			client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "test-client", Version: "1"}, nil)

			session, err := client.Connect(t.Context(), &mcpsdk.StreamableClientTransport{
				Endpoint:             s.resource(),
				OAuthHandler:         oauthHandler,
				DisableStandaloneSSE: true,
			}, nil)
			require.NoError(t, err)

			t.Cleanup(func() { _ = session.Close() })

			// What the client sent on its own.
			assert.Equal(t, "S256", asked.Get("code_challenge_method"))
			assert.NotEmpty(t, asked.Get("code_challenge"))
			assert.Equal(t, s.resource(), strings.TrimSuffix(asked.Get("resource"), "/"))
			assert.Contains(t, asked.Get("scope"), "mcp:read")
			assert.Contains(t, asked.Get("scope"), "offline_access")

			result, err := session.CallTool(t.Context(), &mcpsdk.CallToolParams{Name: "systemStatus"})
			require.NoError(t, err)
			require.False(t, result.IsError)

			text, ok := result.Content[0].(*mcpsdk.TextContent)
			require.True(t, ok)
			assert.Contains(t, text.Text, "test-instance")

			// The call was made as alice: the list shows her application.
			r := s.get(s.issuer()+"/grants", bearer(s.aliceJWT))
			require.Equal(t, http.StatusOK, r.status)

			var grants []mcpoauth.GrantView
			r.json(t, &grants)
			require.Len(t, grants, 1)
			assert.Equal(t, "Test Client", grants[0].ClientName)
			assert.Equal(t, "localhost:43123", grants[0].RedirectHost)
			assert.False(t, grants[0].Write)

			// None of the routes of the authorization server is a tool.
			list, err := session.ListTools(t.Context(), nil)
			require.NoError(t, err)
			require.NotEmpty(t, list.Tools)

			for _, tool := range list.Tools {
				assert.NotContains(t, strings.ToLower(tool.Name), "oauthconsent", tool.Name)
				assert.NotContains(t, strings.ToLower(tool.Name), "oauthgrant", tool.Name)
			}
		})
	}
}

// An access token is a credential for the MCP endpoint and for nothing else.
func TestTokenIsOnlyAcceptedByTheMCPEndpoint(t *testing.T) {
	t.Parallel()

	s := newServer(t, "")
	issued := s.signIn(s.adminJWT, true)
	require.True(t, s.accepted(issued.AccessToken))

	// The same routes answer a session, so a refusal is about the token.
	for _, path := range []string{"/api/users/me", "/api/settings", "/api/users", "/api/oauth/grants"} {
		require.Equal(t, http.StatusOK, s.get(s.url+path, bearer(s.adminJWT)).status, path)

		for name, option := range map[string]with{
			"bearer":         bearer(issued.AccessToken),
			"bare header":    header("Authorization", issued.AccessToken),
			"API key":        header("X-API-KEY", issued.AccessToken),
			"session cookie": header("Cookie", portainer.AuthCookieKey+"="+issued.AccessToken),
			"refresh token":  bearer(issued.RefreshToken),
		} {
			assert.Equal(t, http.StatusUnauthorized, s.get(s.url+path, option).status, path+" "+name)
		}

		assert.Equal(t, http.StatusUnauthorized, s.get(s.url+path+"?token="+url.QueryEscape(issued.AccessToken)).status, path+" query")
	}

	// Writes are refused the same way.
	r := s.sendJSON(http.MethodPut, s.url+"/api/settings", map[string]any{"EnableMCPServer": false}, bearer(issued.AccessToken))
	assert.Equal(t, http.StatusUnauthorized, r.status, string(r.body))

	// At the MCP endpoint: the refresh token is not an access token, the
	// token is not read from anywhere but the Authorization header, and it
	// does not combine with an API key.
	assert.False(t, s.accepted(issued.RefreshToken))
	assert.Equal(t, http.StatusUnauthorized, s.mcpCall(toolsList, header("X-API-KEY", issued.AccessToken)).status)
	assert.Equal(t, http.StatusUnauthorized, s.mcpCall(toolsList, header("Cookie", portainer.AuthCookieKey+"="+issued.AccessToken), sameOrigin).status)
	assert.Equal(t, http.StatusUnauthorized, s.do(http.MethodPost, s.resource()+"?access_token="+url.QueryEscape(issued.AccessToken), strings.NewReader(toolsList), header("Content-Type", "application/json")).status)
	assert.Equal(t, http.StatusUnauthorized, s.mcpCall(toolsList, bearer(issued.AccessToken), header("X-API-KEY", s.adminKey)).status)

	// What the endpoint accepted before is unchanged: a session JWT and the
	// session cookie are not credentials there, an API key is.
	assert.Equal(t, http.StatusUnauthorized, s.mcpCall(toolsList, bearer(s.adminJWT)).status)
	assert.Equal(t, http.StatusUnauthorized, s.mcpCall(toolsList, header("Cookie", portainer.AuthCookieKey+"="+s.adminJWT), sameOrigin).status)
	assert.Equal(t, http.StatusOK, s.mcpCall(toolsList, header("X-API-KEY", s.adminKey)).status)

	// A token that is refused is reported as such, so that the client refreshes.
	r = s.mcpCall(toolsList, bearer("pmo_1_"+strings.Repeat("A", 43)))
	require.Equal(t, http.StatusUnauthorized, r.status)
	assert.Contains(t, r.header.Get("WWW-Authenticate"), `error="invalid_token"`)
	assert.Contains(t, r.header.Get("WWW-Authenticate"), "resource_metadata=")
}

// The routes of the consent page and of the lists cannot be reached through
// the MCP endpoint, whatever credential the call carries.
func TestSessionRoutesRefuseInProcessCalls(t *testing.T) {
	t.Parallel()

	s := newServer(t, "")
	issued := s.signIn(s.adminJWT, true)
	sealed := s.authorize(s.authorizeParams())

	for name, credential := range map[string]inprocess.Credential{
		"API key":      inprocess.APIKeyCredential(s.adminKey),
		"access token": inprocess.BearerCredential(issued.AccessToken),
	} {
		for _, call := range []*inprocess.Request{
			{Method: http.MethodGet, Path: "/oauth/grants"},
			{Method: http.MethodGet, Path: "/oauth/grants", Query: url.Values{"all": {"true"}}},
			{Method: http.MethodDelete, Path: "/oauth/grants/1"},
			{Method: http.MethodGet, Path: "/oauth/consent", Query: url.Values{"request": {sealed}}},
			{Method: http.MethodPost, Path: "/oauth/consent", Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"Request":"` + sealed + `","Approve":true,"Write":true}`)},
		} {
			call.Credential = credential

			response, err := s.dispatcher.Do(t.Context(), call)
			require.NoError(t, err)
			assert.Equal(t, http.StatusForbidden, response.StatusCode, name+" "+call.Method+" "+call.Path)
		}

		// The same call with the same credential reaches other routes.
		response, err := s.dispatcher.Do(t.Context(), &inprocess.Request{Method: http.MethodGet, Path: "/users/me", Credential: credential})
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, response.StatusCode, name)

		// The settings of the authorization server are among the protected ones.
		response, err = s.dispatcher.Do(t.Context(), &inprocess.Request{
			Method:     http.MethodPut,
			Path:       "/settings",
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       []byte(`{"MCPSettings":{"OAuth":{"ClientDocumentHosts":["evil.example"]}}}`),
			Credential: credential,
		})
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, response.StatusCode, name)
	}

	// Nothing was decided and nothing was removed.
	require.True(t, s.accepted(issued.AccessToken))
	assert.Equal(t, http.StatusOK, s.get(s.issuer()+"/consent?request="+url.QueryEscape(sealed), bearer(s.adminJWT)).status)
}

func TestAuthorizeEndpoint(t *testing.T) {
	t.Parallel()

	s := newServer(t, "/portainer")

	change := func(name string, values ...string) url.Values {
		params := s.authorizeParams()
		if len(values) == 0 {
			params.Del(name)
		} else {
			params[name] = values
		}

		return params
	}

	// Refused without sending the browser anywhere, and without repeating
	// anything of the request.
	for name, params := range map[string]url.Values{
		"unknown client":       change("client_id", "nobody<script>"),
		"foreign redirect":     change("redirect_uri", "https://attacker.example/callback"),
		"look-alike redirect":  change("redirect_uri", "http://localhost.attacker.example:43123/callback"),
		"two redirect URIs":    change("redirect_uri", redirectURI, "https://attacker.example/callback"),
		"two clients":          change("client_id", clientID, "other"),
		"two states":           change("state", "a", "b"),
		"document host":        change("client_id", "https://attacker.example/client.json"),
		"internal document":    change("client_id", "https://169.254.169.254/latest/meta-data"),
		"loopback document":    change("client_id", "https://localhost/client.json"),
		"document over http":   change("client_id", "http://claude.ai/oauth/claude-code-client-metadata"),
		"document with a port": change("client_id", "https://claude.ai:8443/oauth/claude-code-client-metadata"),
	} {
		r := s.get(s.issuer() + "/authorize?" + params.Encode())
		assert.Equal(t, http.StatusBadRequest, r.status, name)
		assert.Empty(t, r.header.Get("Location"), name)
		assert.True(t, strings.HasPrefix(r.header.Get("Content-Type"), "text/plain"), name)
		assert.NotContains(t, string(r.body), "attacker", name)
		assert.NotContains(t, string(r.body), "script", name)
	}

	// Refused at the client's own redirect URI, with state and issuer.
	for name, tc := range map[string]struct {
		params url.Values
		code   string
	}{
		"no PKCE":          {change("code_challenge"), "invalid_request"},
		"plain PKCE":       {change("code_challenge_method", "plain"), "invalid_request"},
		"no method":        {change("code_challenge_method"), "invalid_request"},
		"implicit":         {change("response_type", "token"), "unsupported_response_type"},
		"another resource": {change("resource", "https://other.example/api/mcp"), "invalid_target"},
		"the REST API":     {change("resource", s.public+"/api"), "invalid_target"},
		"second resource":  {change("resource", s.resource(), "https://other.example/api/mcp"), "invalid_target"},
		"unknown scope":    {change("scope", "admin"), "invalid_scope"},
	} {
		r := s.get(s.issuer() + "/authorize?" + tc.params.Encode())
		require.Equal(t, http.StatusFound, r.status, name)

		location, err := url.Parse(r.header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "localhost:43123", location.Host, name)
		assert.Equal(t, tc.code, location.Query().Get("error"), name)
		assert.Equal(t, "client-state", location.Query().Get("state"), name)
		assert.Equal(t, s.issuer(), location.Query().Get("iss"), name)
		assert.Empty(t, location.Query().Get("code"), name)
	}

	// Accepted: the browser goes to the consent page of the application,
	// under the public URL, and gets no cookie and no cacheable answer.
	r := s.get(s.issuer() + "/authorize?" + s.authorizeParams().Encode())
	require.Equal(t, http.StatusFound, r.status)
	assert.True(t, strings.HasPrefix(r.header.Get("Location"), s.public+"/#!/mcp-oauth/consent?request="))
	assert.Empty(t, r.header.Values("Set-Cookie"))
	assert.Equal(t, "no-store", r.header.Get("Cache-Control"))
	assert.Contains(t, r.header.Get("Content-Security-Policy"), "frame-ancestors 'none'")

	// A session makes no difference to this endpoint: consent is never skipped.
	withSession := s.get(s.issuer()+"/authorize?"+s.authorizeParams().Encode(), header("Cookie", portainer.AuthCookieKey+"="+s.aliceJWT))
	require.Equal(t, http.StatusFound, withSession.status)
	assert.Contains(t, withSession.header.Get("Location"), "/#!/mcp-oauth/consent?request=")

	assert.Equal(t, http.StatusMethodNotAllowed, s.postForm(s.issuer()+"/authorize", s.authorizeParams()).status)
}

func TestConsentRoutes(t *testing.T) {
	t.Parallel()

	s := newServer(t, "")
	sealed := s.authorize(s.authorizeParams())
	inspect := s.issuer() + "/consent?request=" + url.QueryEscape(sealed)
	decision := map[string]any{"Request": sealed, "Approve": true, "Write": true}

	// No session, no consent.
	assert.Equal(t, http.StatusUnauthorized, s.get(inspect).status)
	assert.Equal(t, http.StatusUnauthorized, s.sendJSON(http.MethodPost, s.issuer()+"/consent", decision).status)

	// A page of another site cannot approve with the user's cookie.
	crossSite := s.sendJSON(http.MethodPost, s.issuer()+"/consent", decision,
		header("Cookie", portainer.AuthCookieKey+"="+s.aliceJWT), header("Origin", "https://attacker.example"), header("Sec-Fetch-Site", "cross-site"))
	assert.Equal(t, http.StatusForbidden, crossSite.status)

	noOrigin := s.sendJSON(http.MethodPost, s.issuer()+"/consent", decision, header("Cookie", portainer.AuthCookieKey+"="+s.aliceJWT))
	assert.Equal(t, http.StatusForbidden, noOrigin.status)

	r := s.get(inspect, bearer(s.aliceJWT))
	require.Equal(t, http.StatusOK, r.status, string(r.body))
	assert.Equal(t, "no-store", r.header.Get("Cache-Control"))

	var view map[string]any
	r.json(t, &view)
	assert.Equal(t, "Test Client", view["ClientName"])
	assert.Equal(t, "registered", view["ClientKind"])
	assert.Equal(t, "localhost:43123", view["RedirectHost"])
	assert.Equal(t, true, view["LoopbackOnly"])
	assert.Equal(t, true, view["WriteRequested"])
	assert.Equal(t, true, view["WriteAvailable"])
	assert.Equal(t, "alice", view["Username"])
	assert.Equal(t, s.resource(), view["Resource"])

	// It is alice's request now.
	assert.Equal(t, http.StatusBadRequest, s.get(inspect, bearer(s.bobJWT)).status)
	assert.Equal(t, http.StatusBadRequest, s.sendJSON(http.MethodPost, s.issuer()+"/consent", decision, bearer(s.bobJWT)).status)
	assert.Equal(t, http.StatusBadRequest, s.sendJSON(http.MethodPost, s.issuer()+"/consent", decision, bearer(s.adminJWT)).status)

	// A request altered on the way is not this server's request.
	forged := map[string]any{"Request": sealed[:len(sealed)-3] + "AAA", "Approve": true}
	assert.Equal(t, http.StatusBadRequest, s.sendJSON(http.MethodPost, s.issuer()+"/consent", forged, bearer(s.aliceJWT)).status)
	assert.Equal(t, http.StatusBadRequest, s.sendJSON(http.MethodPost, s.issuer()+"/consent", map[string]any{"Approve": true}, bearer(s.aliceJWT)).status)

	result := s.decide(sealed, s.aliceJWT, true, true)
	require.NotEmpty(t, result.Get("code"))

	// Decided once.
	assert.Equal(t, http.StatusBadRequest, s.sendJSON(http.MethodPost, s.issuer()+"/consent", decision, bearer(s.aliceJWT)).status)
	assert.Equal(t, http.StatusBadRequest, s.get(inspect, bearer(s.aliceJWT)).status)

	// A refusal reaches the client as such.
	sealed = s.authorize(s.authorizeParams())
	result = s.decide(sealed, s.aliceJWT, false, false)
	assert.Equal(t, "access_denied", result.Get("error"))
	assert.Equal(t, s.issuer(), result.Get("iss"))
	assert.Empty(t, result.Get("code"))
}

// Consent is given by a person in a browser session. An API key is not one:
// a script that holds a key could otherwise start an authorization, approve
// it itself and keep a grant that outlives the key and its expiry.
func TestConsentNeedsASession(t *testing.T) {
	t.Parallel()

	s := newServer(t, "")
	sealed := s.authorize(s.authorizeParams())
	inspect := s.issuer() + "/consent?request=" + url.QueryEscape(sealed)
	decision := map[string]any{"Request": sealed, "Approve": true, "Write": true}

	for name, options := range map[string][]with{
		"API key":                          {header("X-API-KEY", s.aliceKey)},
		"administrator's API key":          {header("X-API-KEY", s.adminKey)},
		"API key next to another's cookie": {header("X-API-KEY", s.aliceKey), header("Cookie", portainer.AuthCookieKey+"="+s.bobJWT), sameOrigin},
	} {
		assert.Equal(t, http.StatusUnauthorized, s.get(inspect, options...).status, name)
		assert.Equal(t, http.StatusUnauthorized, s.sendJSON(http.MethodPost, s.issuer()+"/consent", decision, options...).status, name)
	}

	// Nobody owns the request yet, and nothing was approved.
	r := s.get(s.issuer()+"/grants?all=true", bearer(s.adminJWT))
	require.Equal(t, http.StatusOK, r.status)
	assert.JSONEq(t, "[]", string(r.body))

	// A session does, by cookie as the browser sends it or as bearer token.
	r = s.get(inspect, header("Cookie", portainer.AuthCookieKey+"="+s.aliceJWT))
	require.Equal(t, http.StatusOK, r.status, string(r.body))
	assert.Equal(t, "alice", r.field(t, "Username"))

	r = s.sendJSON(http.MethodPost, s.issuer()+"/consent", decision, header("Cookie", portainer.AuthCookieKey+"="+s.aliceJWT), sameOrigin)
	require.Equal(t, http.StatusOK, r.status, string(r.body))

	// Listing and ending connected applications with an API key stays possible.
	issued := s.signIn(s.aliceJWT, false)

	r = s.get(s.issuer()+"/grants", header("X-API-KEY", s.aliceKey))
	require.Equal(t, http.StatusOK, r.status)

	var grants []mcpoauth.GrantView
	r.json(t, &grants)
	require.Len(t, grants, 1)

	assert.Equal(t, http.StatusNoContent, s.do(http.MethodDelete, s.issuer()+"/grants/"+jsonNumber(grants[0].ID), nil, header("X-API-KEY", s.aliceKey)).status)
	assert.False(t, s.accepted(issued.AccessToken))
}

// A code that was approved before the password changed is worth nothing
// afterwards: the session it was approved in has ended.
func TestCodeDoesNotSurviveAPasswordChange(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(s *server) reply{
		"the user changes the password": func(s *server) reply {
			return s.sendJSON(http.MethodPut, s.url+"/api/users/2/passwd", map[string]string{"Password": alicePass, "NewPassword": "another-password-5678"}, bearer(s.aliceJWT))
		},
		"an administrator resets it": func(s *server) reply {
			return s.sendJSON(http.MethodPut, s.url+"/api/users/2", map[string]string{"NewPassword": "reset-by-admin-5678"}, bearer(s.adminJWT))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s := newServer(t, "")
			code := s.code(s.aliceJWT, false)
			bobsCode := s.code(s.bobJWT, false)

			r := change(s)
			require.Less(t, r.status, 300, string(r.body))

			r = s.exchange(code)
			require.Equal(t, http.StatusBadRequest, r.status, string(r.body))
			assert.Equal(t, "invalid_grant", r.field(t, "error"))

			r = s.get(s.issuer()+"/grants?all=true", bearer(s.adminJWT))
			require.Equal(t, http.StatusOK, r.status)
			assert.JSONEq(t, "[]", string(r.body))

			assert.Equal(t, http.StatusOK, s.exchange(bobsCode).status, "another user's code is not affected")
		})
	}
}

func TestTokenEndpoint(t *testing.T) {
	t.Parallel()

	s := newServer(t, "/portainer")

	code := s.code(s.aliceJWT, false)

	r := s.exchange(code)
	require.Equal(t, http.StatusOK, r.status, string(r.body))
	assert.Equal(t, "no-store", r.header.Get("Cache-Control"))
	assert.Equal(t, "application/json", r.header.Get("Content-Type"))

	var issued tokens
	r.json(t, &issued)
	assert.Equal(t, "Bearer", issued.TokenType)
	assert.Equal(t, 900, issued.ExpiresIn)
	assert.Equal(t, "mcp:read", issued.Scope)
	assert.NotEqual(t, 2, strings.Count(issued.AccessToken, "."), "opaque, not a JWT")
	require.True(t, s.accepted(issued.AccessToken))

	// The code a second time: refused, and what it produced is revoked.
	r = s.exchange(code)
	require.Equal(t, http.StatusBadRequest, r.status)
	assert.Equal(t, "invalid_grant", r.field(t, "error"))
	assert.False(t, s.accepted(issued.AccessToken))
	assert.Equal(t, "invalid_grant", s.refresh(issued.RefreshToken).field(t, "error"))

	// Refusals of the code grant
	for name, change := range map[string]func(url.Values){
		"wrong verifier":   func(form url.Values) { form.Set("code_verifier", strings.Repeat("x", 50)) },
		"no verifier":      func(form url.Values) { form.Del("code_verifier") },
		"another redirect": func(form url.Values) { form.Set("redirect_uri", "http://localhost:1/callback") },
		"another client":   func(form url.Values) { form.Set("client_id", "other") },
		"no client":        func(form url.Values) { form.Del("client_id") },
		"another resource": func(form url.Values) { form.Set("resource", "https://other.example/api/mcp") },
		"two codes":        func(form url.Values) { form.Add("code", "second") },
	} {
		form := url.Values{
			"grant_type": {"authorization_code"}, "code": {s.code(s.aliceJWT, false)}, "redirect_uri": {redirectURI},
			"client_id": {clientID}, "code_verifier": {verifier}, "resource": {s.resource()},
		}
		change(form)

		r := s.postForm(s.issuer()+"/token", form)
		assert.Equal(t, http.StatusBadRequest, r.status, name)
		assert.Contains(t, []string{"invalid_grant", "invalid_request", "invalid_target"}, r.field(t, "error"), name)
		assert.Empty(t, r.field(t, "access_token"), name)
	}

	// Refresh: both tokens are replaced, the old refresh token is spent.
	issued = s.signIn(s.aliceJWT, false)

	r = s.refresh(issued.RefreshToken)
	require.Equal(t, http.StatusOK, r.status, string(r.body))

	var rotated tokens
	r.json(t, &rotated)
	assert.NotEqual(t, issued.RefreshToken, rotated.RefreshToken)
	assert.NotEqual(t, issued.AccessToken, rotated.AccessToken)
	assert.True(t, s.accepted(rotated.AccessToken))
	assert.False(t, s.accepted(issued.AccessToken))

	// Right after the rotation the spent token is refused and the grant is
	// left alone (the clock cannot be moved here; the later case, where the
	// grant is revoked, is tested on the service).
	r = s.refresh(issued.RefreshToken)
	require.Equal(t, http.StatusBadRequest, r.status)
	assert.Equal(t, "invalid_grant", r.field(t, "error"))
	assert.True(t, s.accepted(rotated.AccessToken))

	// Other requests the endpoint does not serve
	for name, form := range map[string]url.Values{
		"client credentials": {"grant_type": {"client_credentials"}, "client_id": {clientID}},
		"password":           {"grant_type": {"password"}, "username": {"alice"}, "password": {alicePass}},
		"no grant type":      {"client_id": {clientID}},
		"refresh, forged":    {"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {"pmr_1_" + strings.Repeat("A", 43)}},
		"refresh by another": {"grant_type": {"refresh_token"}, "client_id": {"other"}, "refresh_token": {rotated.RefreshToken}},
	} {
		r := s.postForm(s.issuer()+"/token", form)
		assert.Equal(t, http.StatusBadRequest, r.status, name)
		assert.NotEmpty(t, r.field(t, "error"), name)
	}

	assert.Equal(t, http.StatusMethodNotAllowed, s.get(s.issuer()+"/token?grant_type=refresh_token&client_id="+clientID+"&refresh_token="+rotated.RefreshToken).status)

	// Parameters in the address are not read.
	r = s.postForm(s.issuer()+"/token?grant_type=refresh_token&client_id="+clientID+"&refresh_token="+url.QueryEscape(rotated.RefreshToken), url.Values{})
	assert.Equal(t, http.StatusBadRequest, r.status)

	// Too large a body
	r = s.postForm(s.issuer()+"/token", url.Values{"grant_type": {"refresh_token"}, "padding": {strings.Repeat("a", 20000)}})
	assert.Equal(t, http.StatusBadRequest, r.status)

	assert.True(t, s.accepted(rotated.AccessToken), "none of the refusals cost the grant")

	// Revocation: the same answer for a known and an unknown token.
	for _, token := range []string{"unknown", "pmo_1_" + strings.Repeat("A", 43), rotated.RefreshToken} {
		r := s.postForm(s.issuer()+"/revoke", url.Values{"token": {token}, "client_id": {clientID}})
		assert.Equal(t, http.StatusOK, r.status)
		assert.Empty(t, r.body)
	}

	assert.False(t, s.accepted(rotated.AccessToken))
	assert.Equal(t, "invalid_grant", s.refresh(rotated.RefreshToken).field(t, "error"))
}

// What happens to connected applications when the account changes.
func TestAccountEvents(t *testing.T) {
	t.Parallel()

	t.Run("the user changes the password", func(t *testing.T) {
		t.Parallel()

		s := newServer(t, "")
		alices, bobs := s.signIn(s.aliceJWT, false), s.signIn(s.bobJWT, false)

		r := s.sendJSON(http.MethodPut, s.url+"/api/users/2/passwd", map[string]string{"Password": alicePass, "NewPassword": "another-password-5678"}, bearer(s.aliceJWT))
		require.Equal(t, http.StatusNoContent, r.status, string(r.body))

		assert.False(t, s.accepted(alices.AccessToken))
		assert.Equal(t, "invalid_grant", s.refresh(alices.RefreshToken).field(t, "error"))
		assert.True(t, s.accepted(bobs.AccessToken))
	})

	t.Run("an administrator resets the password", func(t *testing.T) {
		t.Parallel()

		s := newServer(t, "")
		alices, bobs := s.signIn(s.aliceJWT, false), s.signIn(s.bobJWT, false)

		r := s.sendJSON(http.MethodPut, s.url+"/api/users/2", map[string]string{"NewPassword": "reset-by-admin-5678"}, bearer(s.adminJWT))
		require.Equal(t, http.StatusOK, r.status, string(r.body))

		assert.False(t, s.accepted(alices.AccessToken))
		assert.Equal(t, "invalid_grant", s.refresh(alices.RefreshToken).field(t, "error"))
		assert.True(t, s.accepted(bobs.AccessToken))
	})

	t.Run("another change of the user keeps them", func(t *testing.T) {
		t.Parallel()

		s := newServer(t, "")
		alices := s.signIn(s.aliceJWT, false)

		r := s.sendJSON(http.MethodPut, s.url+"/api/users/2", map[string]any{"Role": 1}, bearer(s.adminJWT))
		require.Equal(t, http.StatusOK, r.status, string(r.body))

		// The role applies from the next call on: alice may list users now.
		require.True(t, s.accepted(alices.AccessToken))

		response, err := s.dispatcher.Do(t.Context(), &inprocess.Request{Method: http.MethodGet, Path: "/settings", Credential: inprocess.BearerCredential(alices.AccessToken)})
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, response.StatusCode)

		r = s.sendJSON(http.MethodPut, s.url+"/api/users/2", map[string]any{"Role": 2}, bearer(s.adminJWT))
		require.Equal(t, http.StatusOK, r.status, string(r.body))

		response, err = s.dispatcher.Do(t.Context(), &inprocess.Request{Method: http.MethodGet, Path: "/settings", Credential: inprocess.BearerCredential(alices.AccessToken)})
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, response.StatusCode)
	})

	t.Run("the user is removed", func(t *testing.T) {
		t.Parallel()

		s := newServer(t, "")
		alices, bobs := s.signIn(s.aliceJWT, false), s.signIn(s.bobJWT, false)

		r := s.do(http.MethodDelete, s.url+"/api/users/2", nil, bearer(s.adminJWT))
		require.Equal(t, http.StatusNoContent, r.status, string(r.body))

		assert.False(t, s.accepted(alices.AccessToken))
		assert.Equal(t, "invalid_grant", s.refresh(alices.RefreshToken).field(t, "error"))
		assert.True(t, s.accepted(bobs.AccessToken))

		r = s.get(s.issuer()+"/grants?all=true", bearer(s.adminJWT))
		require.Equal(t, http.StatusOK, r.status)

		var grants []mcpoauth.GrantView
		r.json(t, &grants)
		require.Len(t, grants, 1)
		assert.Equal(t, "bob", grants[0].Username)
	})

	t.Run("the public URL changes", func(t *testing.T) {
		t.Parallel()

		s := newServer(t, "")
		issued := s.signIn(s.aliceJWT, false)
		original := s.public

		setPublicURL := func(address string) {
			r := s.sendJSON(http.MethodPut, s.url+"/api/settings", map[string]any{"PublicURL": address}, bearer(s.adminJWT))
			require.Equal(t, http.StatusOK, r.status, string(r.body))
		}

		// Saving the same address again changes nothing.
		setPublicURL(original)
		require.True(t, s.accepted(issued.AccessToken))

		// Same listener, another name for it: the token was issued for the
		// MCP endpoint at the old address.
		s.public = strings.Replace(original, "127.0.0.1", "localhost", 1)
		setPublicURL(s.public)

		assert.False(t, s.accepted(issued.AccessToken))

		// Going back to the old address does not bring the grants back.
		s.public = original
		setPublicURL(original)

		assert.False(t, s.accepted(issued.AccessToken))
		assert.Equal(t, "invalid_grant", s.refresh(issued.RefreshToken).field(t, "error"))

		r := s.get(s.issuer()+"/grants?all=true", bearer(s.adminJWT))
		require.Equal(t, http.StatusOK, r.status)
		assert.JSONEq(t, "[]", string(r.body))

		// A new sign-in at the restored address works.
		assert.True(t, s.accepted(s.signIn(s.aliceJWT, false).AccessToken))
	})
}

func TestGrantRoutes(t *testing.T) {
	t.Parallel()

	s := newServer(t, "")
	alices, bobs := s.signIn(s.aliceJWT, true), s.signIn(s.bobJWT, false)

	list := func(session string, all bool) (int, []mcpoauth.GrantView, string) {
		address := s.issuer() + "/grants"
		if all {
			address += "?all=true"
		}

		r := s.get(address, bearer(session))

		var grants []mcpoauth.GrantView
		if r.status == http.StatusOK {
			r.json(t, &grants)
		}

		return r.status, grants, string(r.body)
	}

	assert.Equal(t, http.StatusUnauthorized, s.get(s.issuer()+"/grants").status)

	status, own, body := list(s.aliceJWT, false)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, own, 1)
	assert.Equal(t, "alice", own[0].Username)
	assert.True(t, own[0].Write)

	status, _, _ = list(s.aliceJWT, true)
	assert.Equal(t, http.StatusForbidden, status)

	status, all, allBody := list(s.adminJWT, true)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, all, 2)

	status, admins, _ := list(s.adminJWT, false)
	require.Equal(t, http.StatusOK, status)
	assert.Empty(t, admins)

	// No list holds a token or anything a token could be derived from.
	for _, listed := range []string{body, allBody} {
		for _, secret := range []string{alices.AccessToken, alices.RefreshToken, mcpoauth.Digest(alices.AccessToken), mcpoauth.Digest(alices.RefreshToken), mcpoauth.Digest(bobs.AccessToken), "Digest", "pmo_", "pmr_"} {
			assert.NotContains(t, listed, secret)
		}
	}

	var bobsGrant mcpoauth.GrantView

	for _, grant := range all {
		if grant.Username == "bob" {
			bobsGrant = grant
		}
	}

	// Users disconnect their own applications only.
	remove := func(id portainer.MCPOAuthGrantID, session string) int {
		return s.do(http.MethodDelete, s.issuer()+"/grants/"+jsonNumber(id), nil, bearer(session)).status
	}

	assert.Equal(t, http.StatusNotFound, remove(bobsGrant.ID, s.aliceJWT))
	assert.Equal(t, http.StatusNotFound, remove(9999, s.aliceJWT))
	assert.Equal(t, http.StatusUnauthorized, s.do(http.MethodDelete, s.issuer()+"/grants/"+jsonNumber(own[0].ID), nil).status)
	assert.True(t, s.accepted(bobs.AccessToken))

	assert.Equal(t, http.StatusNoContent, remove(own[0].ID, s.aliceJWT))
	assert.False(t, s.accepted(alices.AccessToken))
	assert.Equal(t, "invalid_grant", s.refresh(alices.RefreshToken).field(t, "error"))

	// An administrator disconnects anyone's.
	assert.Equal(t, http.StatusNoContent, remove(bobsGrant.ID, s.adminJWT))
	assert.False(t, s.accepted(bobs.AccessToken))
}

// sameOrigin makes a request with a cookie pass the cross-site check, as a
// page of the application itself would, so that what refuses it is the
// credential.
func sameOrigin(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }

// What a token may do follows the user's consent and, at every call, the
// MCP setting and the user's own rights.
func TestReadOnlyAndWriteTokens(t *testing.T) {
	t.Parallel()

	s := newServer(t, "")
	readOnly := s.signIn(s.adminJWT, false)
	readWrite := s.signIn(s.adminJWT, true)

	require.Equal(t, "mcp:read", readOnly.Scope)
	require.Equal(t, "mcp:read mcp:write", readWrite.Scope)

	hasWriteTool := func(accessToken string) bool {
		r := s.mcpCall(toolsList, bearer(accessToken))
		require.Equal(t, http.StatusOK, r.status, string(r.body))
		require.Contains(t, string(r.body), `"systemStatus"`)

		return strings.Contains(string(r.body), `"SettingsUpdate"`)
	}

	// A change of another user's account: only an administrator may make it.
	rename := func(accessToken string) int {
		response, err := s.dispatcher.Do(t.Context(), &inprocess.Request{
			Method:     http.MethodPut,
			Path:       "/users/2",
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       []byte(`{"UseCache":true}`),
			Credential: inprocess.BearerCredential(accessToken),
		})
		require.NoError(t, err)

		if response.StatusCode == http.StatusForbidden && accessToken == readOnly.AccessToken {
			assert.Contains(t, string(response.Body), "This application was connected without permission to make changes")
			assert.NotContains(t, string(response.Body), "API key")
		}

		return response.StatusCode
	}

	read := func(accessToken string) int {
		response, err := s.dispatcher.Do(t.Context(), &inprocess.Request{Method: http.MethodGet, Path: "/users", Credential: inprocess.BearerCredential(accessToken)})
		require.NoError(t, err)

		return response.StatusCode
	}

	assert.True(t, hasWriteTool(readWrite.AccessToken))
	assert.False(t, hasWriteTool(readOnly.AccessToken), "a read-only token gets the read-only tools")

	assert.Equal(t, http.StatusOK, read(readOnly.AccessToken))
	assert.Equal(t, http.StatusForbidden, rename(readOnly.AccessToken), "and every call it makes is held to reading")
	assert.Equal(t, http.StatusOK, rename(readWrite.AccessToken))

	// Refreshing does not change what was consented to.
	r := s.refresh(readOnly.RefreshToken)
	require.Equal(t, http.StatusOK, r.status)

	var refreshed tokens
	r.json(t, &refreshed)
	assert.Equal(t, "mcp:read", refreshed.Scope)
	assert.False(t, hasWriteTool(refreshed.AccessToken))
	assert.Equal(t, http.StatusForbidden, rename(refreshed.AccessToken))

	// The setting is looked at on every call: switched off, a token with
	// consent to changes is served the read-only tools too.
	s.settings(func(cfg *portainer.Settings) { cfg.MCPSettings.AllowWrites = false })
	assert.False(t, hasWriteTool(readWrite.AccessToken))

	s.settings(func(cfg *portainer.Settings) { cfg.MCPSettings.AllowWrites = true })
	assert.True(t, hasWriteTool(readWrite.AccessToken))
	assert.False(t, hasWriteTool(refreshed.AccessToken), "and switching it on gives a read-only token nothing")

	// A token never gives more than the user has: bob is no administrator.
	bobs := s.signIn(s.bobJWT, true)
	assert.Equal(t, http.StatusForbidden, read(bobs.AccessToken))
	assert.Equal(t, http.StatusForbidden, rename(bobs.AccessToken))
}

func jsonNumber(id portainer.MCPOAuthGrantID) string {
	raw, _ := json.Marshal(id)

	return string(raw)
}

// The settings of the authorization server are validated when they are saved.
func TestSettings(t *testing.T) {
	t.Parallel()

	s := newServer(t, "")

	save := func(oauth map[string]any) int {
		return s.sendJSON(http.MethodPut, s.url+"/api/settings", map[string]any{"MCPSettings": map[string]any{"OAuth": oauth}}, bearer(s.adminJWT)).status
	}

	assert.Equal(t, http.StatusForbidden, s.sendJSON(http.MethodPut, s.url+"/api/settings", map[string]any{"MCPSettings": map[string]any{"OAuth": map[string]any{"Enabled": false}}}, bearer(s.aliceJWT)).status)

	for name, oauth := range map[string]map[string]any{
		"host with scheme":  {"ClientDocumentHosts": []string{"https://claude.ai"}},
		"address as host":   {"ClientDocumentHosts": []string{"169.254.169.254"}},
		"http redirect":     {"Clients": []map[string]any{{"ID": "a", "Name": "A", "RedirectURIs": []string{"http://example.com/cb"}}}},
		"address as ID":     {"Clients": []map[string]any{{"ID": "https://claude.ai/x", "Name": "A", "RedirectURIs": []string{"http://localhost/cb"}}}},
		"wildcard redirect": {"Clients": []map[string]any{{"ID": "a", "Name": "A", "RedirectURIs": []string{"https://*.example.com/cb"}}}},
	} {
		assert.Equal(t, http.StatusBadRequest, save(oauth), name)
	}

	require.Equal(t, http.StatusOK, save(map[string]any{"ClientDocumentHosts": []string{"Claude.ai", "example.com"}}))

	var stored portainer.MCPOAuthSettings

	s.settings(func(cfg *portainer.Settings) { stored = cfg.MCPSettings.OAuth })
	assert.Equal(t, []string{"claude.ai", "example.com"}, stored.ClientDocumentHosts)
	assert.True(t, stored.Enabled, "fields that are not sent are kept")
	assert.Len(t, stored.Clients, 1)

	// While OAuth is on, the public URL cannot be removed or made unusable,
	// whichever field the request changes; another usable URL is accepted.
	put := func(payload map[string]any) reply {
		return s.sendJSON(http.MethodPut, s.url+"/api/settings", payload, bearer(s.adminJWT))
	}

	for name, payload := range map[string]map[string]any{
		"removed":                   {"PublicURL": ""},
		"plain http":                {"PublicURL": "http://gateway.example.com/portainer"},
		"removed with other fields": {"PublicURL": "", "EnableMCPServer": true, "MCPSettings": map[string]any{"OAuth": map[string]any{"Enabled": true}}},
	} {
		r := put(payload)
		require.Equal(t, http.StatusBadRequest, r.status, name)
		assert.Contains(t, r.field(t, "message"), "needs a public URL that starts with https://", name)
	}

	s.settings(func(cfg *portainer.Settings) { stored = cfg.MCPSettings.OAuth })
	assert.True(t, stored.Enabled)

	assert.Equal(t, http.StatusOK, put(map[string]any{"PublicURL": "https://other.example.com/portainer"}).status)
	// Switching OAuth off and removing the URL in one request is consistent.
	assert.Equal(t, http.StatusOK, put(map[string]any{"PublicURL": "", "MCPSettings": map[string]any{"OAuth": map[string]any{"Enabled": false}}}).status)

	// Without a usable public URL the server cannot be switched on.
	s.settings(func(cfg *portainer.Settings) {
		cfg.PublicURL = "http://gateway.example.com"
		cfg.MCPSettings.OAuth.Enabled = false
	})
	assert.Equal(t, http.StatusBadRequest, save(map[string]any{"Enabled": true}))

	s.settings(func(cfg *portainer.Settings) { cfg.PublicURL = "" })
	assert.Equal(t, http.StatusBadRequest, save(map[string]any{"Enabled": true}))

	s.settings(func(cfg *portainer.Settings) { cfg.PublicURL = "https://gateway.example.com/portainer" })
	assert.Equal(t, http.StatusOK, save(map[string]any{"Enabled": true}))
}

// The endpoints that need no session are limited per client address, and
// nobody is banned: behind a gateway that is not declared as trusted proxy
// every client has the gateway's address, and one of them must not be able to
// lock the others out of signing in and of refreshing.
func TestPublicEndpointsAreRateLimited(t *testing.T) {
	t.Parallel()

	s := newStrictServer(t)
	issued := s.signIn(s.aliceJWT, false)

	authorize := s.issuer() + "/authorize?" + s.authorizeParams().Encode()

	// More requests at once than the budget for discovery and authorization
	var limited reply

	refused := 0

	for range 80 {
		if r := s.get(authorize); r.status == http.StatusTooManyRequests {
			refused++
			limited = r
		} else {
			require.Equal(t, http.StatusFound, r.status)
		}
	}

	require.Positive(t, refused)
	require.Less(t, refused, 80)

	retryAfter, err := strconv.Atoi(limited.header.Get("Retry-After"))
	require.NoError(t, err, "a refused request is told when to come back")
	assert.GreaterOrEqual(t, retryAfter, 1)
	assert.LessOrEqual(t, retryAfter, 5)

	assert.Equal(t, http.StatusTooManyRequests, s.get(s.issuer()+"/.well-known/openid-configuration").status, "discovery shares that budget")

	// The token endpoint has a budget of its own: the flood above does not
	// stop a client from refreshing.
	r := s.refresh(issued.RefreshToken)
	require.Equal(t, http.StatusOK, r.status, string(r.body))

	var refreshed tokens
	r.json(t, &refreshed)

	// Its own budget is bounded too, and refusals there are answered in the
	// form of the endpoint.
	refused = 0

	for range 60 {
		r := s.postForm(s.issuer()+"/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {"garbage"}})
		if r.status == http.StatusTooManyRequests {
			refused++

			assert.NotEmpty(t, r.header.Get("Retry-After"))
			assert.Equal(t, "application/json", r.header.Get("Content-Type"))
			assert.NotEmpty(t, r.field(t, "error"))
		}
	}

	assert.Positive(t, refused)

	// Nobody is banned: once the rate is back under the limit, requests are
	// served again.
	time.Sleep(time.Duration(retryAfter)*time.Second + 200*time.Millisecond)

	assert.Equal(t, http.StatusFound, s.get(authorize).status)
	assert.Equal(t, http.StatusOK, s.get(s.issuer()+"/.well-known/openid-configuration").status)
	assert.True(t, s.accepted(refreshed.AccessToken))

	time.Sleep(2 * time.Second)
	assert.Equal(t, http.StatusOK, s.refresh(refreshed.RefreshToken).status)
}
