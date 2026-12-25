package mcpoauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testPublicURL = "https://gateway.example.com/portainer"
	testIssuer    = testPublicURL + "/api/oauth"
	testResource  = testPublicURL + "/api/mcp"
	testClientID  = "test-client"
	testRedirect  = "http://localhost:43123/callback"
	testVerifier  = "verifier-0123456789-0123456789-0123456789-0123456789"

	alice portainer.UserID = 2
	bob   portainer.UserID = 3
)

type fixture struct {
	t       *testing.T
	service *Service
	store   dataservices.DataStore
	now     time.Time
	mu      sync.Mutex
}

func (f *fixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.now
}

func (f *fixture) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.now = f.now.Add(d)
}

func (f *fixture) settings(change func(*portainer.Settings)) {
	f.t.Helper()

	require.NoError(f.t, f.store.UpdateTx(func(tx dataservices.DataStoreTx) error {
		settings, err := tx.Settings().Settings()
		if err != nil {
			return err
		}

		change(settings)

		return tx.Settings().UpdateSettings(settings)
	}))
}

func (f *fixture) config() Config {
	f.t.Helper()

	cfg, err := f.service.Config()
	require.NoError(f.t, err)

	return cfg
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	_, store := datastore.MustNewTestStore(t, true, true)

	f := &fixture{t: t, store: store, now: time.Unix(1_800_000_000, 0)}

	require.NoError(t, store.UpdateTx(func(tx dataservices.DataStoreTx) error {
		for _, user := range []*portainer.User{
			{ID: 1, Username: "admin", Role: portainer.AdministratorRole},
			{ID: alice, Username: "alice", Role: portainer.StandardUserRole},
			{ID: bob, Username: "bob", Role: portainer.StandardUserRole},
		} {
			if err := tx.User().Create(user); err != nil {
				return err
			}
		}

		return nil
	}))

	f.settings(func(settings *portainer.Settings) {
		settings.PublicURL = testPublicURL
		settings.EnableMCPServer = true
		settings.MCPSettings.AllowWrites = true
		settings.MCPSettings.OAuth = portainer.MCPOAuthSettings{
			Enabled: true,
			Clients: []portainer.MCPOAuthClient{
				{ID: testClientID, Name: "Test Client", RedirectURIs: []string{"http://localhost/callback", "http://127.0.0.1/callback"}},
				{ID: "hosted-client", Name: "Hosted", RedirectURIs: []string{"https://hosted.example/callback"}},
			},
		}
	})

	// No test in this file may reach the network: the fetcher's transport
	// fails every request.
	f.service = newService(store, newDocumentFetcher(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected outbound request")

		return nil, http.ErrHandlerTimeout
	})), f.clock)

	return f
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func challengeFor(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func validParams() AuthorizeParams {
	return AuthorizeParams{
		ResponseType:        "code",
		ClientID:            testClientID,
		RedirectURI:         testRedirect,
		State:               "client-state",
		CodeChallenge:       challengeFor(testVerifier),
		CodeChallengeMethod: "S256",
		Scope:               "mcp:read mcp:write offline_access",
		Resources:           []string{testResource},
	}
}

// sealedFrom extracts the sealed request from the address of the consent page.
func sealedFrom(t *testing.T, consentURL string) string {
	t.Helper()

	require.True(t, strings.HasPrefix(consentURL, testPublicURL+"/#!/mcp-oauth/consent?request="), consentURL)

	_, query, _ := strings.Cut(consentURL, "?")
	values, err := url.ParseQuery(query)
	require.NoError(t, err)

	return values.Get("request")
}

func (f *fixture) authorize(params AuthorizeParams) string {
	f.t.Helper()

	consentURL, refusal := f.service.Authorize(f.t.Context(), f.config(), params)
	require.Nil(f.t, refusal)

	return sealedFrom(f.t, consentURL)
}

func queryOf(t *testing.T, redirect string) url.Values {
	t.Helper()

	u, err := url.Parse(redirect)
	require.NoError(t, err)

	return u.Query()
}

// code runs authorization and consent for a user and returns the code.
func (f *fixture) code(user portainer.UserID, write bool) string {
	f.t.Helper()

	sealed := f.authorize(validParams())

	_, err := f.service.OpenRequest(sealed, user)
	require.NoError(f.t, err)

	redirect, err := f.service.Decide(sealed, user, true, write)
	require.NoError(f.t, err)
	require.True(f.t, strings.HasPrefix(redirect, testRedirect+"?"), redirect)

	query := queryOf(f.t, redirect)
	require.Equal(f.t, testIssuer, query.Get("iss"))
	require.Equal(f.t, "client-state", query.Get("state"))
	require.NotEmpty(f.t, query.Get("code"))

	return query.Get("code")
}

func (f *fixture) tokens(user portainer.UserID, write bool) *TokenResponse {
	f.t.Helper()

	tokens, refusal := f.service.ExchangeCode(testClientID, f.code(user, write), testRedirect, testVerifier, []string{testResource})
	require.Nil(f.t, refusal)

	return tokens
}

func (f *fixture) grants() []portainer.MCPOAuthGrant {
	f.t.Helper()

	var grants []portainer.MCPOAuthGrant

	require.NoError(f.t, f.store.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		grants, err = tx.MCPOAuthGrant().ReadAll()

		return err
	}))

	return grants
}

func TestAuthorize_refusals(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	cfg := f.config()

	// Not redirected: the client or its redirect URI is not established.
	for name, change := range map[string]func(*AuthorizeParams){
		"unknown client":           func(p *AuthorizeParams) { p.ClientID = "nobody" },
		"no client":                func(p *AuthorizeParams) { p.ClientID = "" },
		"unregistered redirect":    func(p *AuthorizeParams) { p.RedirectURI = "https://attacker.example/callback" },
		"look-alike redirect":      func(p *AuthorizeParams) { p.RedirectURI = "http://localhost.attacker.example:43123/callback" },
		"redirect of another":      func(p *AuthorizeParams) { p.RedirectURI = "https://hosted.example/callback" },
		"no redirect":              func(p *AuthorizeParams) { p.RedirectURI = "" },
		"document host not listed": func(p *AuthorizeParams) { p.ClientID = "https://evil.example/client.json" },
	} {
		params := validParams()
		change(&params)

		consentURL, refusal := f.service.Authorize(t.Context(), cfg, params)
		require.NotNil(t, refusal, name)
		assert.Empty(t, consentURL, name)
		assert.Empty(t, refusal.Redirect, name)
		assert.NotContains(t, refusal.Description, "attacker", "the refusal must not repeat the request")
	}

	// Redirected to the client with the error, the state and the issuer.
	for name, tc := range map[string]struct {
		change func(*AuthorizeParams)
		code   string
	}{
		"response type token":  {func(p *AuthorizeParams) { p.ResponseType = "token" }, "unsupported_response_type"},
		"no challenge":         {func(p *AuthorizeParams) { p.CodeChallenge, p.CodeChallengeMethod = "", "" }, "invalid_request"},
		"challenge, no method": {func(p *AuthorizeParams) { p.CodeChallengeMethod = "" }, "invalid_request"},
		"plain method":         {func(p *AuthorizeParams) { p.CodeChallenge, p.CodeChallengeMethod = testVerifier, "plain" }, "invalid_request"},
		"malformed challenge":  {func(p *AuthorizeParams) { p.CodeChallenge = "short" }, "invalid_request"},
		"another resource":     {func(p *AuthorizeParams) { p.Resources = []string{"https://other.example/api/mcp"} }, "invalid_target"},
		"one of two resources": {func(p *AuthorizeParams) { p.Resources = []string{testResource, "https://other.example/api"} }, "invalid_target"},
		"the REST API":         {func(p *AuthorizeParams) { p.Resources = []string{testPublicURL + "/api"} }, "invalid_target"},
		"unknown scope only":   {func(p *AuthorizeParams) { p.Scope = "admin" }, "invalid_scope"},
	} {
		params := validParams()
		tc.change(&params)

		_, refusal := f.service.Authorize(t.Context(), cfg, params)
		require.NotNil(t, refusal, name)
		require.True(t, strings.HasPrefix(refusal.Redirect, testRedirect+"?"), name)

		query := queryOf(t, refusal.Redirect)
		assert.Equal(t, tc.code, query.Get("error"), name)
		assert.Equal(t, "client-state", query.Get("state"), name)
		assert.Equal(t, testIssuer, query.Get("iss"), name)
		assert.Empty(t, query.Get("code"), name)
	}

	// Accepted variations
	for name, change := range map[string]func(*AuthorizeParams){
		"no resource":             func(p *AuthorizeParams) { p.Resources = nil },
		"resource with slash":     func(p *AuthorizeParams) { p.Resources = []string{testResource + "/"} },
		"no scope":                func(p *AuthorizeParams) { p.Scope = "" },
		"unknown scope with read": func(p *AuthorizeParams) { p.Scope = "mcp:read profile" },
		"no state":                func(p *AuthorizeParams) { p.State = "" },
		"address form":            func(p *AuthorizeParams) { p.RedirectURI = "http://127.0.0.1:5/callback" },
	} {
		params := validParams()
		change(&params)

		_, refusal := f.service.Authorize(t.Context(), cfg, params)
		assert.Nil(t, refusal, name)
	}

	assert.Empty(t, f.grants(), "authorization requests leave nothing in the database")
}

func TestAuthorize_disabled(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*portainer.Settings){
		"oauth off":     func(s *portainer.Settings) { s.MCPSettings.OAuth.Enabled = false },
		"mcp off":       func(s *portainer.Settings) { s.EnableMCPServer = false },
		"no public URL": func(s *portainer.Settings) { s.PublicURL = "" },
		"http":          func(s *portainer.Settings) { s.PublicURL = "http://gateway.example.com/portainer" },
	} {
		f := newFixture(t)
		tokens := f.tokens(alice, false)

		_, err := f.service.VerifyAccessToken(tokens.AccessToken)
		require.NoError(t, err, name)

		f.settings(change)

		assert.False(t, f.config().Enabled, name)

		_, refusal := f.service.Authorize(t.Context(), f.config(), validParams())
		assert.NotNil(t, refusal, name)

		_, err = f.service.VerifyAccessToken(tokens.AccessToken)
		require.ErrorIs(t, err, ErrInvalidToken, name)

		_, tokenRefusal := f.service.Refresh(testClientID, tokens.RefreshToken, nil)
		require.NotNil(t, tokenRefusal, name)
		assert.Equal(t, "invalid_grant", tokenRefusal.Code, name)
	}
}

func TestConsent(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	sealed := f.authorize(validParams())

	view, err := f.service.OpenRequest(sealed, alice)
	require.NoError(t, err)
	assert.Equal(t, "Test Client", view.ClientName)
	assert.Equal(t, ClientRegistered, view.ClientKind)
	assert.Equal(t, "localhost:43123", view.RedirectHost)
	assert.True(t, view.LoopbackOnly)
	assert.True(t, view.WriteRequested)
	assert.True(t, view.WriteAvailable)
	assert.Equal(t, testResource, view.Resource)

	// The request belongs to the first user who opened it.
	_, err = f.service.OpenRequest(sealed, bob)
	require.ErrorIs(t, err, ErrInvalidRequest)

	_, err = f.service.Decide(sealed, bob, true, true)
	require.ErrorIs(t, err, ErrInvalidRequest)

	// The owner can open it again (a reload), and decides once.
	_, err = f.service.OpenRequest(sealed, alice)
	require.NoError(t, err)

	redirect, err := f.service.Decide(sealed, alice, false, false)
	require.NoError(t, err)

	query := queryOf(t, redirect)
	assert.Equal(t, "access_denied", query.Get("error"))
	assert.Equal(t, "client-state", query.Get("state"))
	assert.Equal(t, testIssuer, query.Get("iss"))
	assert.Empty(t, query.Get("code"))

	for range 2 {
		_, err = f.service.Decide(sealed, alice, true, true)
		require.ErrorIs(t, err, ErrInvalidRequest, "a refused request cannot be approved afterwards")
	}

	_, err = f.service.OpenRequest(sealed, alice)
	require.ErrorIs(t, err, ErrInvalidRequest)

	// An approved request cannot be replayed for a second code.
	sealed = f.authorize(validParams())

	_, err = f.service.Decide(sealed, alice, true, false)
	require.NoError(t, err)

	_, err = f.service.Decide(sealed, alice, true, false)
	require.ErrorIs(t, err, ErrInvalidRequest)

	// Tampered, foreign and expired requests
	for _, forged := range []string{"", "AAAA", sealed[:len(sealed)-2] + "AA", "A" + sealed[1:]} {
		_, err := f.service.OpenRequest(forged, alice)
		require.ErrorIs(t, err, ErrInvalidRequest)
	}

	other := newFixture(t)
	_, err = other.service.OpenRequest(f.authorize(validParams()), alice)
	require.ErrorIs(t, err, ErrInvalidRequest, "a request sealed by another server")

	sealed = f.authorize(validParams())
	f.advance(RequestTTL + time.Second)

	_, err = f.service.OpenRequest(sealed, alice)
	require.ErrorIs(t, err, ErrInvalidRequest)
	_, err = f.service.Decide(sealed, alice, true, false)
	require.ErrorIs(t, err, ErrInvalidRequest)
}

func TestWriteNeedsRequestConsentAndSetting(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		scope       string
		ticked      bool
		allowWrites bool
		write       bool
	}{
		{"asked, ticked, allowed", "mcp:read mcp:write", true, true, true},
		{"asked, not ticked", "mcp:read mcp:write", false, true, false},
		{"not asked, ticked", "mcp:read", true, true, false},
		{"no scope, ticked", "", true, true, false},
		{"asked, ticked, setting off", "mcp:read mcp:write", true, false, false},
		{"write only", "mcp:write", true, true, true},
	} {
		f := newFixture(t)
		f.settings(func(s *portainer.Settings) { s.MCPSettings.AllowWrites = tc.allowWrites })

		params := validParams()
		params.Scope = tc.scope
		sealed := f.authorize(params)

		view, err := f.service.OpenRequest(sealed, alice)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.allowWrites, view.WriteAvailable, tc.name)

		redirect, err := f.service.Decide(sealed, alice, true, tc.ticked)
		require.NoError(t, err, tc.name)

		tokens, refusal := f.service.ExchangeCode(testClientID, queryOf(t, redirect).Get("code"), testRedirect, testVerifier, nil)
		require.Nil(t, refusal, tc.name)

		verified, err := f.service.VerifyAccessToken(tokens.AccessToken)
		require.NoError(t, err, tc.name)
		assert.Equal(t, !tc.write, verified.ReadOnly, tc.name)

		if tc.write {
			assert.Equal(t, "mcp:read mcp:write", tokens.Scope, tc.name)
		} else {
			assert.Equal(t, "mcp:read", tokens.Scope, tc.name)
		}

		// Switching writes on later does not upgrade a read-only grant.
		f.settings(func(s *portainer.Settings) { s.MCPSettings.AllowWrites = true })

		refreshed, refusal := f.service.Refresh(testClientID, tokens.RefreshToken, nil)
		require.Nil(t, refusal, tc.name)

		verified, err = f.service.VerifyAccessToken(refreshed.AccessToken)
		require.NoError(t, err, tc.name)
		assert.Equal(t, !tc.write, verified.ReadOnly, tc.name)
	}
}

func TestExchangeCode(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	tokens := f.tokens(alice, false)
	assert.Equal(t, "Bearer", tokens.TokenType)
	assert.Equal(t, int(AccessTokenTTL.Seconds()), tokens.ExpiresIn)
	assert.True(t, strings.HasPrefix(tokens.AccessToken, AccessTokenPrefix))
	assert.True(t, strings.HasPrefix(tokens.RefreshToken, RefreshTokenPrefix))
	assert.NotEqual(t, 2, strings.Count(tokens.AccessToken, "."), "opaque, not a JWT")

	verified, err := f.service.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, alice, verified.User.ID)
	assert.True(t, verified.ReadOnly)

	// Only digests are stored.
	stored, err := json.Marshal(f.grants())
	require.NoError(t, err)
	assert.NotContains(t, string(stored), tokens.AccessToken)
	assert.NotContains(t, string(stored), tokens.RefreshToken)
	assert.Contains(t, string(stored), Digest(tokens.AccessToken))

	for name, attempt := range map[string]func(code string) (*TokenResponse, *TokenError){
		"wrong verifier": func(code string) (*TokenResponse, *TokenError) {
			return f.service.ExchangeCode(testClientID, code, testRedirect, strings.Repeat("x", 50), nil)
		},
		"no verifier": func(code string) (*TokenResponse, *TokenError) {
			return f.service.ExchangeCode(testClientID, code, testRedirect, "", nil)
		},
		"the challenge as verifier": func(code string) (*TokenResponse, *TokenError) {
			return f.service.ExchangeCode(testClientID, code, testRedirect, challengeFor(testVerifier), nil)
		},
		"another client": func(code string) (*TokenResponse, *TokenError) {
			return f.service.ExchangeCode("hosted-client", code, testRedirect, testVerifier, nil)
		},
		"another redirect URI": func(code string) (*TokenResponse, *TokenError) {
			return f.service.ExchangeCode(testClientID, code, "http://localhost:1/callback", testVerifier, nil)
		},
		"no redirect URI": func(code string) (*TokenResponse, *TokenError) {
			return f.service.ExchangeCode(testClientID, code, "", testVerifier, nil)
		},
		"another resource": func(code string) (*TokenResponse, *TokenError) {
			return f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, []string{"https://other.example/api/mcp"})
		},
		"unknown code": func(string) (*TokenResponse, *TokenError) {
			return f.service.ExchangeCode(testClientID, randomString(), testRedirect, testVerifier, nil)
		},
	} {
		before := len(f.grants())

		response, refusal := attempt(f.code(alice, false))
		require.Nil(t, response, name)
		require.NotNil(t, refusal, name)
		assert.Contains(t, []string{"invalid_grant", "invalid_target"}, refusal.Code, name)
		assert.Len(t, f.grants(), before, name)
	}

	// Expired code
	code := f.code(alice, false)
	f.advance(CodeTTL + time.Second)

	_, refusal := f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, nil)
	require.NotNil(t, refusal)
	assert.Equal(t, "invalid_grant", refusal.Code)

	// A failed attempt spends the code: no second try with the right verifier.
	code = f.code(alice, false)
	_, refusal = f.service.ExchangeCode(testClientID, code, testRedirect, strings.Repeat("y", 50), nil)
	require.NotNil(t, refusal)
	_, refusal = f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, nil)
	require.NotNil(t, refusal)

	// The grant made at the top is untouched by all of this.
	_, err = f.service.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)
}

func TestCodeReuseRevokesTheGrant(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	other := f.tokens(bob, false)

	code := f.code(alice, false)

	tokens, refusal := f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, nil)
	require.Nil(t, refusal)

	_, refusal = f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, nil)
	require.NotNil(t, refusal)
	assert.Equal(t, "invalid_grant", refusal.Code)

	_, err := f.service.VerifyAccessToken(tokens.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken)

	_, refusal = f.service.Refresh(testClientID, tokens.RefreshToken, nil)
	require.NotNil(t, refusal)

	_, err = f.service.VerifyAccessToken(other.AccessToken)
	require.NoError(t, err, "another user's grant is not affected")
}

// The second use of a code can arrive while the first is still being
// answered: after the code was claimed, before its grant is stored. It must
// cost the first use its grant all the same.
func TestCodeReusedWhileTheFirstExchangeIsRunning(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	code := f.code(alice, false)

	var second *TokenError

	f.service.afterCodeClaimed = func() {
		f.service.afterCodeClaimed = nil
		_, second = f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, nil)
	}

	tokens, first := f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, nil)

	require.NotNil(t, second, "the second use is refused")
	assert.Equal(t, "invalid_grant", second.Code)

	require.NotNil(t, first, "and the first use does not keep what it produced")
	assert.Equal(t, "invalid_grant", first.Code)
	assert.Nil(t, tokens)
	assert.Empty(t, f.grants())
}

// Whatever ends a user's sessions ends the codes approved in them: the time
// of the approval is compared with the time the sessions were ended, in the
// transaction that makes the grant.
func TestCodeApprovedBeforeTheSessionsWereEnded(t *testing.T) {
	t.Parallel()

	endSessions := func(f *fixture, user portainer.UserID) {
		require.NoError(t, f.store.UpdateTx(func(tx dataservices.DataStoreTx) error {
			u, err := tx.User().Read(user)
			if err != nil {
				return err
			}

			u.TokenIssueAt = f.clock().Unix()

			return tx.User().Update(user, u)
		}))
	}

	f := newFixture(t)

	// Approved, then the sessions are ended (password or role change)
	code := f.code(alice, false)
	bobs := f.code(bob, false)

	f.advance(5 * time.Second)
	endSessions(f, alice)

	_, refusal := f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, nil)
	require.NotNil(t, refusal)
	assert.Equal(t, "invalid_grant", refusal.Code)
	assert.Empty(t, f.grants())

	_, refusal = f.service.ExchangeCode(testClientID, bobs, testRedirect, testVerifier, nil)
	require.Nil(t, refusal, "another user's code is not affected")

	// In the same second: refused, the order within a second cannot be told
	code = f.code(alice, false)
	endSessions(f, alice)

	_, refusal = f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, nil)
	require.NotNil(t, refusal)

	// Approved in a session that started after the change: accepted
	f.advance(time.Second)

	_, refusal = f.service.ExchangeCode(testClientID, f.code(alice, false), testRedirect, testVerifier, nil)
	require.Nil(t, refusal)
}

func TestCodeExchangedOnceUnderConcurrency(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	code := f.code(alice, false)

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		succeeded int
	)

	for range 8 {
		wg.Go(func() {
			if tokens, _ := f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, nil); tokens != nil {
				mu.Lock()
				succeeded++
				mu.Unlock()
			}
		})
	}

	wg.Wait()

	assert.LessOrEqual(t, succeeded, 1)
	assert.LessOrEqual(t, len(f.grants()), 1)
}

func TestRefreshRotation(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	first := f.tokens(alice, false)

	f.advance(time.Minute)

	second, refusal := f.service.Refresh(testClientID, first.RefreshToken, []string{testResource})
	require.Nil(t, refusal)
	assert.NotEqual(t, first.RefreshToken, second.RefreshToken)
	assert.NotEqual(t, first.AccessToken, second.AccessToken)

	_, err := f.service.VerifyAccessToken(second.AccessToken)
	require.NoError(t, err)

	_, err = f.service.VerifyAccessToken(first.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken, "the access token of before the rotation is replaced")

	// Within the grace period the replaced token is refused and nothing else
	// happens: two refreshes sent together, or a retry after a lost answer.
	f.advance(RefreshGrace - time.Second)

	_, refusal = f.service.Refresh(testClientID, first.RefreshToken, nil)
	require.NotNil(t, refusal)
	assert.Equal(t, "invalid_grant", refusal.Code)

	_, err = f.service.VerifyAccessToken(second.AccessToken)
	require.NoError(t, err, "the grant is left alone")

	third, refusal := f.service.Refresh(testClientID, second.RefreshToken, nil)
	require.Nil(t, refusal, "and its current refresh token still works")

	// After the grace period a replaced token means a copy exists that
	// should not: the grant is revoked.
	f.advance(RefreshGrace + time.Second)

	_, refusal = f.service.Refresh(testClientID, second.RefreshToken, nil)
	require.NotNil(t, refusal)
	assert.Equal(t, "invalid_grant", refusal.Code)

	_, err = f.service.VerifyAccessToken(third.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken)

	_, refusal = f.service.Refresh(testClientID, third.RefreshToken, nil)
	require.NotNil(t, refusal)
	assert.Empty(t, f.grants())
}

func TestRefreshReuse_olderGeneration(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	first := f.tokens(alice, false)

	current := first
	for range 3 {
		var refusal *TokenError

		current, refusal = f.service.Refresh(testClientID, current.RefreshToken, nil)
		require.Nil(t, refusal)
	}

	// Not the most recently replaced token: no grace, even right away.
	_, refusal := f.service.Refresh(testClientID, first.RefreshToken, nil)
	require.NotNil(t, refusal)
	assert.Empty(t, f.grants())
}

// However often a stolen refresh token was rotated since, the copy the
// owner still holds is recognised as an earlier token of the grant, and its
// use ends the grant. With a bounded list of replaced tokens a thief only had
// to rotate once more than the list was long.
func TestRefreshReuseIsDetectedAfterAnyNumberOfRotations(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	original := f.tokens(alice, false)

	thief := original
	for range 50 {
		var refusal *TokenError

		thief, refusal = f.service.Refresh(testClientID, thief.RefreshToken, nil)
		require.Nil(t, refusal)
	}

	_, err := f.service.VerifyAccessToken(thief.AccessToken)
	require.NoError(t, err)

	// The owner's client refreshes with the token it was given.
	f.advance(time.Hour)

	_, refusal := f.service.Refresh(testClientID, original.RefreshToken, nil)
	require.NotNil(t, refusal)
	assert.Equal(t, "invalid_grant", refusal.Code)

	_, err = f.service.VerifyAccessToken(thief.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken, "the grant is revoked")

	_, refusal = f.service.Refresh(testClientID, thief.RefreshToken, nil)
	require.NotNil(t, refusal)
	assert.Empty(t, f.grants())
}

// A token that only names a grant proves nothing: it must not end it.
func TestForgedRefreshTokenDoesNotEndAGrant(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	tokens := f.tokens(alice, false)

	id, ok := parseToken(RefreshTokenPrefix, tokens.RefreshToken)
	require.True(t, ok)

	for range 20 {
		forged, _ := newRefreshToken(id, randomFamily())

		_, refusal := f.service.Refresh(testClientID, forged, nil)
		require.NotNil(t, refusal)

		f.service.Revoke(forged)
	}

	// Same length and prefix, the secret part of the real token replaced
	altered := tokens.RefreshToken[:len(tokens.RefreshToken)-43] + randomString()
	stranger, _ := newRefreshToken(id, randomFamily())
	require.Len(t, altered, len(stranger))

	_, err := f.service.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)

	_, refusal := f.service.Refresh(testClientID, tokens.RefreshToken, nil)
	require.Nil(t, refusal, "the real token still works")
}

// countingStore counts the write transactions.
type countingStore struct {
	dataservices.DataStore
	writes atomic.Int32
}

func (s *countingStore) UpdateTx(fn func(dataservices.DataStoreTx) error) error {
	s.writes.Add(1)

	return s.DataStore.UpdateTx(fn)
}

// The token endpoint needs no session. A token that cannot be valid must not
// cost a write transaction, which would hold up every other writer.
func TestBogusTokensOpenNoWriteTransaction(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	tokens := f.tokens(alice, false)

	id, ok := parseToken(RefreshTokenPrefix, tokens.RefreshToken)
	require.True(t, ok)

	counting := &countingStore{DataStore: f.store}
	f.service.dataStore = counting

	forged, _ := newRefreshToken(id, randomFamily())
	unknownGrant, _ := newRefreshToken(id+1000, randomFamily())

	for _, bogus := range []string{"garbage", forged, unknownGrant, tokens.AccessToken, "pmr_1_" + randomString()} {
		_, refusal := f.service.Refresh(testClientID, bogus, nil)
		require.NotNil(t, refusal)

		f.service.Revoke(bogus + "x")
	}

	_, refusal := f.service.Refresh("another-client", tokens.RefreshToken, nil)
	require.NotNil(t, refusal)

	assert.Zero(t, counting.writes.Load())

	_, refusal = f.service.Refresh(testClientID, tokens.RefreshToken, nil)
	require.Nil(t, refusal)
	assert.EqualValues(t, 1, counting.writes.Load())
}

// A grant is only as good as its client: when an administrator removes the
// registered client, its grants stop working at the next use.
func TestGrantOfARemovedClient(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	tokens := f.tokens(alice, false)

	f.settings(func(s *portainer.Settings) {
		s.MCPSettings.OAuth.Clients = s.MCPSettings.OAuth.Clients[1:]
	})

	_, err := f.service.VerifyAccessToken(tokens.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken)

	_, refusal := f.service.Refresh(testClientID, tokens.RefreshToken, nil)
	require.NotNil(t, refusal)
	assert.Equal(t, "invalid_grant", refusal.Code)

	listed, err := f.service.Grants(alice, false)
	require.NoError(t, err)
	assert.Empty(t, listed, "and it is not listed as connected")
}

// The warning about applications on this computer is about where this
// request returns to, not about what else the client has registered.
func TestLoopbackWarningFollowsTheRedirectOfTheRequest(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.settings(func(s *portainer.Settings) {
		s.MCPSettings.OAuth.Clients = append(s.MCPSettings.OAuth.Clients, portainer.MCPOAuthClient{
			ID: "mixed", Name: "Mixed", RedirectURIs: []string{"http://127.0.0.1:33418/", "https://mixed.example/redirect"},
		})
	})

	for redirect, loopback := range map[string]bool{
		"http://127.0.0.1:40000/":        true,
		"https://mixed.example/redirect": false,
	} {
		params := validParams()
		params.ClientID, params.RedirectURI = "mixed", redirect

		view, err := f.service.OpenRequest(f.authorize(params), alice)
		require.NoError(t, err)
		assert.Equal(t, loopback, view.LoopbackOnly, redirect)
	}
}

func TestRefreshInParallel(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	tokens := f.tokens(alice, false)

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		winners []*TokenResponse
	)

	for range 6 {
		wg.Go(func() {
			if response, _ := f.service.Refresh(testClientID, tokens.RefreshToken, nil); response != nil {
				mu.Lock()
				winners = append(winners, response)
				mu.Unlock()
			}
		})
	}

	wg.Wait()

	require.Len(t, winners, 1, "one refresh wins")

	_, err := f.service.VerifyAccessToken(winners[0].AccessToken)
	require.NoError(t, err, "and the grant survives the others")
}

func TestRefresh_refusals(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	tokens := f.tokens(alice, false)
	bobs := f.tokens(bob, false)

	for name, attempt := range map[string]func() (*TokenResponse, *TokenError){
		"another client": func() (*TokenResponse, *TokenError) {
			return f.service.Refresh("hosted-client", tokens.RefreshToken, nil)
		},
		"no client":    func() (*TokenResponse, *TokenError) { return f.service.Refresh("", tokens.RefreshToken, nil) },
		"access token": func() (*TokenResponse, *TokenError) { return f.service.Refresh(testClientID, tokens.AccessToken, nil) },
		"forged for the grant": func() (*TokenResponse, *TokenError) {
			return f.service.Refresh(testClientID, "pmr_1_"+randomString(), nil)
		},
		"garbage": func() (*TokenResponse, *TokenError) { return f.service.Refresh(testClientID, "garbage", nil) },
		"another resource": func() (*TokenResponse, *TokenError) {
			return f.service.Refresh(testClientID, tokens.RefreshToken, []string{"https://other.example/api/mcp"})
		},
	} {
		response, refusal := attempt()
		require.Nil(t, response, name)
		require.NotNil(t, refusal, name)
	}

	// None of the refusals above cost anyone a grant: guessing identifiers
	// must not be a way to disconnect other users.
	for _, token := range []string{tokens.AccessToken, bobs.AccessToken} {
		_, err := f.service.VerifyAccessToken(token)
		require.NoError(t, err)
	}

	// Unused for longer than the refresh token lives
	f.advance(RefreshTokenTTL + time.Second)

	_, refusal := f.service.Refresh(testClientID, tokens.RefreshToken, nil)
	require.NotNil(t, refusal)
	assert.Equal(t, "invalid_grant", refusal.Code)
}

func TestLifetimes(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	tokens := f.tokens(alice, false)
	start := f.clock()

	f.advance(AccessTokenTTL - time.Second)
	_, err := f.service.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)

	f.advance(2 * time.Second)
	_, err = f.service.VerifyAccessToken(tokens.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken)

	// Used every 20 days, the grant still ends 90 days after it was made.
	for f.clock().Sub(start) < GrantTTL-25*24*time.Hour {
		f.advance(20 * 24 * time.Hour)

		var refusal *TokenError

		tokens, refusal = f.service.Refresh(testClientID, tokens.RefreshToken, nil)
		require.Nil(t, refusal)
	}

	f.advance(GrantTTL - f.clock().Sub(start) - time.Minute)

	last, refusal := f.service.Refresh(testClientID, tokens.RefreshToken, nil)
	require.Nil(t, refusal)
	assert.LessOrEqual(t, last.ExpiresIn, 60, "nothing outlives the grant")

	f.advance(2 * time.Minute)

	_, err = f.service.VerifyAccessToken(last.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken)

	_, refusal = f.service.Refresh(testClientID, last.RefreshToken, nil)
	require.NotNil(t, refusal)

	f.service.Cleanup()
	assert.Empty(t, f.grants())
}

func TestRevoke(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	byRefresh := f.tokens(alice, false)
	byAccess := f.tokens(alice, false)
	untouched := f.tokens(bob, false)

	rotated, refusal := f.service.Refresh(testClientID, untouched.RefreshToken, nil)
	require.Nil(t, refusal)

	f.service.Revoke(byRefresh.RefreshToken)
	f.service.Revoke(byAccess.AccessToken)
	f.service.Revoke("garbage")
	f.service.Revoke("pmo_1_" + randomString())
	f.service.Revoke(untouched.RefreshToken) // replaced: not a credential anymore
	f.service.Revoke(untouched.AccessToken)

	for _, token := range []string{byRefresh.AccessToken, byAccess.AccessToken} {
		_, err := f.service.VerifyAccessToken(token)
		require.ErrorIs(t, err, ErrInvalidToken)
	}

	_, refusal = f.service.Refresh(testClientID, byAccess.RefreshToken, nil)
	require.NotNil(t, refusal)

	_, err := f.service.VerifyAccessToken(rotated.AccessToken)
	require.NoError(t, err)
}

func TestVerifyAccessToken(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	tokens := f.tokens(alice, false)

	for _, token := range []string{"", "garbage", tokens.RefreshToken, tokens.AccessToken + "x", "pmo_1_" + randomString(), "pmo_999_" + randomString()} {
		_, err := f.service.VerifyAccessToken(token)
		require.ErrorIs(t, err, ErrInvalidToken, token[:min(len(token), 8)])
	}

	// The role is read at every use.
	require.NoError(t, f.store.UpdateTx(func(tx dataservices.DataStoreTx) error {
		user, err := tx.User().Read(alice)
		if err != nil {
			return err
		}

		user.Role = portainer.AdministratorRole

		return tx.User().Update(alice, user)
	}))

	verified, err := f.service.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, portainer.AdministratorRole, verified.User.Role)

	// The use is recorded, at most once a minute.
	created := f.grants()[0].LastUsedAt
	f.advance(30 * time.Second)
	_, err = f.service.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, created, f.grants()[0].LastUsedAt)

	f.advance(time.Minute)
	_, err = f.service.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, f.clock().Unix(), f.grants()[0].LastUsedAt)

	// A grant does not survive a change of the address of the MCP endpoint:
	// its audience is not this endpoint anymore.
	f.settings(func(s *portainer.Settings) { s.PublicURL = "https://other.example.com" })

	_, err = f.service.VerifyAccessToken(tokens.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken)

	_, refusal := f.service.Refresh(testClientID, tokens.RefreshToken, nil)
	require.NotNil(t, refusal)

	f.settings(func(s *portainer.Settings) { s.PublicURL = testPublicURL })

	// The user is removed.
	require.NoError(t, f.store.UpdateTx(func(tx dataservices.DataStoreTx) error { return tx.User().Delete(alice) }))

	_, err = f.service.VerifyAccessToken(tokens.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken)

	_, refusal = f.service.Refresh(testClientID, tokens.RefreshToken, nil)
	require.NotNil(t, refusal)
}

func TestCodeOfARemovedUser(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	code := f.code(alice, false)

	require.NoError(t, f.store.UpdateTx(func(tx dataservices.DataStoreTx) error { return tx.User().Delete(alice) }))

	_, refusal := f.service.ExchangeCode(testClientID, code, testRedirect, testVerifier, nil)
	require.NotNil(t, refusal)
	assert.Empty(t, f.grants())
}

func TestGrantsListAndRevoke(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	alices := f.tokens(alice, true)
	f.advance(time.Second)
	bobs := f.tokens(bob, false)

	own, err := f.service.Grants(alice, false)
	require.NoError(t, err)
	require.Len(t, own, 1)
	assert.Equal(t, "Test Client", own[0].ClientName)
	assert.Equal(t, "localhost:43123", own[0].RedirectHost)
	assert.Equal(t, "alice", own[0].Username)
	assert.True(t, own[0].Write)

	all, err := f.service.Grants(1, true)
	require.NoError(t, err)
	require.Len(t, all, 2)
	assert.Equal(t, "bob", all[0].Username, "newest first")

	// Nothing a token could be derived from is in a list.
	listed, err := json.Marshal(all)
	require.NoError(t, err)

	for _, secret := range []string{alices.AccessToken, alices.RefreshToken, Digest(alices.AccessToken), Digest(alices.RefreshToken), Digest(bobs.AccessToken), "Digest"} {
		assert.NotContains(t, string(listed), secret)
	}

	// Users end their own; an administrator ends anyone's.
	require.ErrorIs(t, f.service.RevokeGrant(own[0].ID, bob, false), ErrGrantNotFound)
	require.ErrorIs(t, f.service.RevokeGrant(9999, alice, false), ErrGrantNotFound)

	_, err = f.service.VerifyAccessToken(alices.AccessToken)
	require.NoError(t, err)

	require.NoError(t, f.service.RevokeGrant(own[0].ID, alice, false))

	_, err = f.service.VerifyAccessToken(alices.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken)

	require.NoError(t, f.service.RevokeGrant(all[0].ID, 1, true))

	_, err = f.service.VerifyAccessToken(bobs.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken)
}

func TestGrantsPerUserAreBounded(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	first := f.tokens(alice, false)
	bobs := f.tokens(bob, false)

	var last *TokenResponse

	for range maxGrantsPerUser {
		f.advance(time.Second)

		last = f.tokens(alice, false)
	}

	own, err := f.service.Grants(alice, false)
	require.NoError(t, err)
	assert.Len(t, own, maxGrantsPerUser)

	_, err = f.service.VerifyAccessToken(first.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken, "the one used longest ago made room")

	for _, token := range []string{last.AccessToken, bobs.AccessToken} {
		_, err = f.service.VerifyAccessToken(token)
		require.NoError(t, err)
	}
}

func TestMetadata(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	cfg := f.config()

	server := cfg.ServerMetadata()
	assert.Equal(t, testIssuer, server.Issuer)
	assert.Equal(t, testIssuer+"/authorize", server.AuthorizationEndpoint)
	assert.Equal(t, testIssuer+"/token", server.TokenEndpoint)
	assert.Equal(t, testIssuer+"/revoke", server.RevocationEndpoint)
	assert.Equal(t, []string{"S256"}, server.CodeChallengeMethodsSupported)
	assert.Equal(t, []string{"none"}, server.TokenEndpointAuthMethodsSupported)
	assert.True(t, server.ClientIDMetadataDocumentSupported)
	assert.True(t, server.AuthorizationResponseIssParameterSupported)

	raw, err := json.Marshal(server)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "registration_endpoint")

	resource := cfg.ResourceMetadata()
	assert.Equal(t, testResource, resource.Resource)
	assert.Equal(t, []string{testIssuer}, resource.AuthorizationServers)
	assert.NotContains(t, resource.ScopesSupported, ScopeOffline)

	assert.Equal(t, `Bearer resource_metadata="`+testResource+`/.well-known/oauth-protected-resource", scope="mcp:read mcp:write"`, cfg.Challenge(""))
	assert.Contains(t, cfg.Challenge("invalid_token"), `error="invalid_token"`)

	// With no host allowed, documents are not announced.
	f.settings(func(s *portainer.Settings) { s.MCPSettings.OAuth.ClientDocumentHosts = []string{} })
	assert.False(t, f.config().ServerMetadata().ClientIDMetadataDocumentSupported)
	assert.Equal(t, DefaultClientDocumentHosts, ConfigFromSettings(&portainer.Settings{}).DocumentHosts)
}

// A client known by its metadata document goes through the same flow.
func TestDocumentClientFlow(t *testing.T) {
	t.Parallel()

	var host *documentHost

	host = newDocumentHost(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/impostor.json" {
			_, _ = w.Write([]byte(documentJSON(host.id("/client.json"))))

			return
		}

		_, _ = w.Write([]byte(documentJSON(host.id(r.URL.Path))))
	})

	f := newFixture(t)
	f.service = newService(f.store, host.fetcher, f.clock)
	f.settings(func(s *portainer.Settings) { s.MCPSettings.OAuth.ClientDocumentHosts = []string{host.host} })

	clientID := host.id("/client.json")

	params := validParams()
	params.ClientID = clientID
	sealed := f.authorize(params)

	view, err := f.service.OpenRequest(sealed, alice)
	require.NoError(t, err)
	assert.Equal(t, ClientDocument, view.ClientKind)
	assert.Equal(t, clientID, view.ClientID)

	redirect, err := f.service.Decide(sealed, alice, true, false)
	require.NoError(t, err)

	tokens, refusal := f.service.ExchangeCode(clientID, queryOf(t, redirect).Get("code"), testRedirect, testVerifier, nil)
	require.Nil(t, refusal)

	_, err = f.service.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)

	// A document that names another client is refused, and so is a
	// redirect URI the document does not list.
	params.ClientID = host.id("/impostor.json")
	_, authRefusal := f.service.Authorize(t.Context(), f.config(), params)
	require.NotNil(t, authRefusal)
	assert.Empty(t, authRefusal.Redirect)

	params.ClientID = clientID
	params.RedirectURI = "https://attacker.example/callback"
	_, authRefusal = f.service.Authorize(t.Context(), f.config(), params)
	require.NotNil(t, authRefusal)
	assert.Empty(t, authRefusal.Redirect)

	// The host is taken off the list: the client is not accepted anymore.
	f.settings(func(s *portainer.Settings) { s.MCPSettings.OAuth.ClientDocumentHosts = []string{"claude.ai"} })

	_, err = f.service.VerifyAccessToken(tokens.AccessToken)
	require.ErrorIs(t, err, ErrInvalidToken, "and the grant made for it is not used anymore")

	_, tokenRefusal := f.service.Refresh(clientID, tokens.RefreshToken, nil)
	require.NotNil(t, tokenRefusal)

	params.RedirectURI = testRedirect
	_, authRefusal = f.service.Authorize(t.Context(), f.config(), params)
	require.NotNil(t, authRefusal)
}
