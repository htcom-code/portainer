package mcpoauth_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/adminmonitor"
	"github.com/portainer/portainer/api/apikey"
	"github.com/portainer/portainer/api/crypto"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/http/csrf"
	"github.com/portainer/portainer/api/http/handler"
	"github.com/portainer/portainer/api/http/handler/mcp"
	mcpoauthhandler "github.com/portainer/portainer/api/http/handler/mcpoauth"
	"github.com/portainer/portainer/api/http/handler/settings"
	"github.com/portainer/portainer/api/http/handler/system"
	"github.com/portainer/portainer/api/http/handler/users"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/http/middlewares"
	"github.com/portainer/portainer/api/http/offlinegate"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/authorization"
	"github.com/portainer/portainer/api/jwt"
	"github.com/portainer/portainer/api/mcpoauth"

	"github.com/stretchr/testify/require"
)

const (
	clientID     = "test-client"
	redirectURI  = "http://localhost:43123/callback"
	verifier     = "verifier-0123456789-0123456789-0123456789-0123456789"
	alicePass    = "alice-password-1234"
	otherAppHTML = "<html>another application at the root of the host</html>"
)

// server is Portainer with the MCP endpoint and its authorization server, in
// the middleware chain Server.Start builds, behind a listener. With a
// sub-path it stands behind a gateway that serves Portainer under that path,
// forwards the well-known addresses at the root of the host, and serves
// another application everywhere else.
type server struct {
	t          *testing.T
	url        string // address of the listener
	public     string // public URL of Portainer
	store      dataservices.DataStore
	dispatcher *inprocess.Dispatcher
	adminKey   string
	aliceKey   string
	adminJWT   string
	aliceJWT   string
	bobJWT     string
	http       *http.Client
}

type passwordChecker struct{}

func (passwordChecker) Check(string) bool { return true }

// generous never limits: most tests send more requests in a second than one
// client address may.
var generous = mcpoauthhandler.Limits{PerSecond: 1e6, Burst: 1e6, TokenPerSecond: 1e6, TokenBurst: 1e6}

func newServer(t *testing.T, subPath string) *server {
	t.Helper()

	return newServerWithLimits(t, subPath, generous)
}

// newStrictServer limits the endpoints without session as a real server does.
func newStrictServer(t *testing.T) *server {
	t.Helper()

	return newServerWithLimits(t, "", mcpoauthhandler.Limits{})
}

func newServerWithLimits(t *testing.T, subPath string, limits mcpoauthhandler.Limits) *server {
	t.Helper()

	_, store := datastore.MustNewTestStore(t, true, true)

	cryptoService := crypto.Service{}

	hash, err := cryptoService.Hash(alicePass)
	require.NoError(t, err)

	admin := &portainer.User{ID: 1, Username: "admin", Role: portainer.AdministratorRole}
	alice := &portainer.User{ID: 2, Username: "alice", Role: portainer.StandardUserRole, Password: hash}
	bob := &portainer.User{ID: 3, Username: "bob", Role: portainer.StandardUserRole}

	require.NoError(t, store.UpdateTx(func(tx dataservices.DataStoreTx) error {
		for _, user := range []*portainer.User{admin, alice, bob} {
			if err := tx.User().Create(user); err != nil {
				return err
			}
		}

		return nil
	}))

	jwtService, err := jwt.NewService("1h", store)
	require.NoError(t, err)

	apiKeyService := apikey.NewAPIKeyService(store.APIKeyRepository(), store.User())
	bouncer := security.NewRequestBouncer(t.Context(), store, jwtService, apiKeyService)

	s := &server{t: t, store: store, dispatcher: inprocess.NewDispatcher()}

	s.adminKey, _, err = apiKeyService.GenerateApiKey(*admin, "admin key")
	require.NoError(t, err)
	s.aliceKey, _, err = apiKeyService.GenerateApiKey(*alice, "alice key")
	require.NoError(t, err)

	for user, token := range map[*portainer.User]*string{admin: &s.adminJWT, alice: &s.aliceJWT, bob: &s.bobJWT} {
		*token, _, err = jwtService.GenerateToken(&portainer.TokenData{ID: user.ID, Username: user.Username, Role: user.Role})
		require.NoError(t, err)
	}

	oauthService := mcpoauth.NewService(store)
	bouncer.SetMCPTokenVerifier(mcpoauthhandler.TokenVerifier{Service: oauthService})

	settingsHandler := settings.NewHandler(bouncer)
	settingsHandler.DataStore = store
	settingsHandler.FileService, err = filesystem.NewService(t.TempDir(), "")
	require.NoError(t, err)

	userHandler := users.NewHandler(bouncer, security.NewRateLimiter(100000, time.Second, time.Second, nil), apiKeyService, passwordChecker{})
	userHandler.DataStore = store
	userHandler.CryptoService = cryptoService
	userHandler.AuthorizationService = authorization.NewService(store)

	api := &handler.Handler{
		MCPHandler:      mcp.NewHandler(bouncer, store, s.dispatcher, nil),
		MCPOAuthHandler: mcpoauthhandler.NewHandler(bouncer, oauthService, limits),
		SettingsHandler: settingsHandler,
		SystemHandler:   system.NewHandler(bouncer, &portainer.Status{Version: portainer.APIVersion, InstanceID: "test-instance"}, store, nil, nil),
		UserHandler:     userHandler,
	}

	chain := adminmonitor.New(time.Hour, store).WithRedirect(offlinegate.NewOfflineGate().WaitingMiddleware(2*time.Second, api))
	chain = middlewares.WithPanicLogger(middlewares.WithSlowRequestsLogger(chain))

	chain, err = csrf.WithProtect(chain, nil)
	require.NoError(t, err)

	s.dispatcher.Bind(chain)

	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case subPath == "":
			chain.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, subPath+"/"):
			// As a reverse proxy does it: Portainer receives a request line
			// without the sub-path.
			forwarded := r.Clone(r.Context())
			forwarded.URL.Path = strings.TrimPrefix(r.URL.Path, subPath)
			forwarded.URL.RawPath = strings.TrimPrefix(r.URL.RawPath, subPath)
			forwarded.RequestURI = forwarded.URL.RequestURI()

			chain.ServeHTTP(w, forwarded)
		case strings.HasPrefix(r.URL.Path, "/.well-known/"):
			chain.ServeHTTP(w, r)
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, otherAppHTML)
		}
	}))
	t.Cleanup(listener.Close)

	s.url = listener.URL
	s.public = listener.URL + subPath
	s.http = &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	s.settings(func(cfg *portainer.Settings) {
		cfg.PublicURL = s.public
		cfg.EnableMCPServer = true
		cfg.MCPSettings = portainer.MCPSettings{
			AllowWrites:     true,
			DisableGuidance: true,
			OAuth: portainer.MCPOAuthSettings{
				Enabled: true,
				Clients: []portainer.MCPOAuthClient{
					{ID: clientID, Name: "Test Client", RedirectURIs: []string{"http://localhost/callback", "http://127.0.0.1/callback"}},
				},
			},
		}
	})

	return s
}

func (s *server) settings(change func(*portainer.Settings)) {
	s.t.Helper()

	require.NoError(s.t, s.store.UpdateTx(func(tx dataservices.DataStoreTx) error {
		cfg, err := tx.Settings().Settings()
		if err != nil {
			return err
		}

		change(cfg)

		return tx.Settings().UpdateSettings(cfg)
	}))
}

func (s *server) issuer() string   { return s.public + "/api/oauth" }
func (s *server) resource() string { return s.public + "/api/mcp" }

type reply struct {
	status int
	header http.Header
	body   []byte
}

func (r reply) json(t *testing.T, v any) {
	t.Helper()
	require.NoError(t, json.Unmarshal(r.body, v), string(r.body))
}

func (r reply) field(t *testing.T, name string) string {
	t.Helper()

	var fields map[string]any
	r.json(t, &fields)

	value, _ := fields[name].(string)

	return value
}

// with sets a request header.
type with func(*http.Request)

func bearer(token string) with {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

func header(name, value string) with {
	return func(r *http.Request) { r.Header.Set(name, value) }
}

func (s *server) do(method, address string, body io.Reader, options ...with) reply {
	s.t.Helper()

	req, err := http.NewRequestWithContext(s.t.Context(), method, address, body)
	require.NoError(s.t, err)

	for _, option := range options {
		option(req)
	}

	resp, err := s.http.Do(req)
	require.NoError(s.t, err)

	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	require.NoError(s.t, err)

	return reply{status: resp.StatusCode, header: resp.Header, body: raw}
}

func (s *server) get(address string, options ...with) reply {
	return s.do(http.MethodGet, address, nil, options...)
}

func (s *server) postForm(address string, form url.Values, options ...with) reply {
	options = append([]with{header("Content-Type", "application/x-www-form-urlencoded")}, options...)

	return s.do(http.MethodPost, address, strings.NewReader(form.Encode()), options...)
}

func (s *server) sendJSON(method, address string, payload any, options ...with) reply {
	s.t.Helper()

	raw, err := json.Marshal(payload)
	require.NoError(s.t, err)

	options = append([]with{header("Content-Type", "application/json")}, options...)

	return s.do(method, address, bytes.NewReader(raw), options...)
}

func challengeOf(v string) string {
	sum := sha256.Sum256([]byte(v))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *server) authorizeParams() url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"state":                 {"client-state"},
		"code_challenge":        {challengeOf(verifier)},
		"code_challenge_method": {"S256"},
		"scope":                 {"mcp:read mcp:write offline_access"},
		"resource":              {s.resource()},
	}
}

// authorize sends the authorization request as a browser without a session
// would and returns the sealed request from the address of the consent page.
func (s *server) authorize(params url.Values) string {
	s.t.Helper()

	r := s.get(s.issuer() + "/authorize?" + params.Encode())
	require.Equal(s.t, http.StatusFound, r.status, string(r.body))

	location := r.header.Get("Location")
	require.True(s.t, strings.HasPrefix(location, s.public+"/#!/mcp-oauth/consent?request="), location)

	_, query, _ := strings.Cut(location, "?")
	values, err := url.ParseQuery(query)
	require.NoError(s.t, err)

	return values.Get("request")
}

// decide posts the user's decision and returns the parameters the client
// receives at its redirect URI.
func (s *server) decide(sealed, session string, approve, write bool) url.Values {
	s.t.Helper()

	r := s.sendJSON(http.MethodPost, s.issuer()+"/consent", map[string]any{"Request": sealed, "Approve": approve, "Write": write}, bearer(session))
	require.Equal(s.t, http.StatusOK, r.status, string(r.body))

	redirect := r.field(s.t, "RedirectURL")
	require.True(s.t, strings.HasPrefix(redirect, redirectURI+"?"), redirect)

	u, err := url.Parse(redirect)
	require.NoError(s.t, err)

	return u.Query()
}

func (s *server) code(session string, write bool) string {
	s.t.Helper()

	sealed := s.authorize(s.authorizeParams())

	r := s.get(s.issuer()+"/consent?request="+url.QueryEscape(sealed), bearer(session))
	require.Equal(s.t, http.StatusOK, r.status, string(r.body))

	result := s.decide(sealed, session, true, write)
	require.Equal(s.t, s.issuer(), result.Get("iss"))
	require.Equal(s.t, "client-state", result.Get("state"))
	require.NotEmpty(s.t, result.Get("code"))

	return result.Get("code")
}

func (s *server) exchange(code string) reply {
	return s.postForm(s.issuer()+"/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
		"resource":      {s.resource()},
	})
}

type tokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func (s *server) signIn(session string, write bool) tokens {
	s.t.Helper()

	r := s.exchange(s.code(session, write))
	require.Equal(s.t, http.StatusOK, r.status, string(r.body))

	var issued tokens
	r.json(s.t, &issued)
	require.NotEmpty(s.t, issued.AccessToken)
	require.NotEmpty(s.t, issued.RefreshToken)

	return issued
}

func (s *server) refresh(refreshToken string) reply {
	return s.postForm(s.issuer()+"/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
		"resource":      {s.resource()},
	})
}

const toolsList = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

// mcpCall sends a request to the MCP endpoint in the shape of the
// 2025-11-25 revision, which needs no session, and returns the answer.
func (s *server) mcpCall(body string, options ...with) reply {
	options = append([]with{
		header("Content-Type", "application/json"),
		header("Accept", "application/json, text/event-stream"),
		header("MCP-Protocol-Version", "2025-06-18"),
	}, options...)

	return s.do(http.MethodPost, s.resource(), strings.NewReader(body), options...)
}

// accepted tells whether the MCP endpoint serves a request with the token.
func (s *server) accepted(accessToken string) bool {
	s.t.Helper()

	r := s.mcpCall(toolsList, bearer(accessToken))
	if r.status == http.StatusUnauthorized {
		return false
	}

	require.Equal(s.t, http.StatusOK, r.status, string(r.body))

	return true
}
