package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/oauth/oauthtest"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

const (
	testState = "test-state"
	testNonce = "test-nonce"
)

// login walks the browser part of the flow and returns the code issued by the fake provider
func login(t *testing.T, srv *oauthtest.Server, service *Service, provider *portainer.OAuthProvider, verifier string) string {
	t.Helper()

	code, state, err := srv.Authorize(service.AuthCodeURL(provider, testState, verifier, testNonce))
	require.NoError(t, err)
	require.Equal(t, testState, state)

	return code
}

func TestAuthCodeURL(t *testing.T) {
	t.Parallel()

	service := NewService()
	verifier := oauth2.GenerateVerifier()

	provider := &portainer.OAuthProvider{
		Kind:             portainer.OAuthProviderKindGoogle,
		Issuer:           GoogleIssuer,
		ClientID:         "client id",
		AuthorizationURI: "https://accounts.example.com/auth",
		RedirectURI:      "https://portainer.example.com/sub path/?a=b&c=d",
		Scopes:           "profile,email",
	}

	u, err := url.Parse(service.AuthCodeURL(provider, testState, verifier, testNonce))
	require.NoError(t, err)

	query := u.Query()
	assert.Equal(t, "code", query.Get("response_type"))
	assert.Equal(t, testState, query.Get("state"))
	assert.Equal(t, "S256", query.Get("code_challenge_method"))
	assert.Equal(t, oauth2.S256ChallengeFromVerifier(verifier), query.Get("code_challenge"))
	assert.NotContains(t, u.RawQuery, verifier, "the verifier never leaves the server")
	assert.Equal(t, testNonce, query.Get("nonce"))
	assert.Equal(t, "login", query.Get("prompt"), "prompt=login is sent unless SSO is on")

	// Parameters are encoded, they used to be concatenated as they were
	assert.Equal(t, "client id", query.Get("client_id"))
	assert.Equal(t, provider.RedirectURI, query.Get("redirect_uri"))
	assert.Equal(t, "openid profile email", query.Get("scope"), "openid is added for an OpenID Connect provider")

	// A provider without issuer gets no nonce: nothing could check it
	provider.Kind = portainer.OAuthProviderKindCustom
	provider.Issuer = ""
	provider.SSO = true

	u, err = url.Parse(service.AuthCodeURL(provider, testState, verifier, testNonce))
	require.NoError(t, err)
	assert.False(t, u.Query().Has("nonce"))
	assert.False(t, u.Query().Has("prompt"))
	assert.Equal(t, "profile email", u.Query().Get("scope"))
	assert.Equal(t, "S256", u.Query().Get("code_challenge_method"), "PKCE is used with every provider")
}

func TestAuthenticate_PKCEVerifierRequired(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	service := NewService()
	provider := srv.Provider(portainer.OAuthProviderKindGoogle)
	verifier := oauth2.GenerateVerifier()

	// The verifier of the login is sent with the code
	code := login(t, srv, service, &provider, verifier)
	info, err := service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
	require.NoError(t, err)
	assert.Equal(t, "subject-1", info.Subject)
	assert.Equal(t, verifier, srv.Verifier())

	// A code presented with another verifier is refused by the provider
	code = login(t, srv, service, &provider, verifier)
	_, err = service.Authenticate(t.Context(), &provider, code, oauth2.GenerateVerifier(), testNonce)
	require.Error(t, err)

	// So is a code presented without verifier
	code = login(t, srv, service, &provider, verifier)
	_, err = service.Authenticate(t.Context(), &provider, code, "", testNonce)
	require.Error(t, err)

	// And a wrong code
	login(t, srv, service, &provider, verifier)
	_, err = service.Authenticate(t.Context(), &provider, "wrong-code", verifier, testNonce)
	require.Error(t, err)
}

func TestAuthenticate_OIDCIDTokenVerification(t *testing.T) {
	t.Parallel()

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	f := func(name string, misbehave func(srv *oauthtest.Server), nonce string, valid bool) {
		t.Helper()

		srv := oauthtest.NewServer()
		defer srv.Close()

		if misbehave != nil {
			srv.Set(misbehave)
		}

		service := NewService()
		provider := srv.Provider(portainer.OAuthProviderKindGoogle)
		verifier := oauth2.GenerateVerifier()

		code := login(t, srv, service, &provider, verifier)
		info, err := service.Authenticate(t.Context(), &provider, code, verifier, nonce)

		if valid {
			require.NoError(t, err, name)
			assert.Equal(t, "subject-1", info.Subject, name)
			assert.Equal(t, "test-oauth-user@example.com", info.Username, name)
			assert.True(t, info.EmailVerified, name)

			return
		}

		require.ErrorIs(t, err, ErrInvalidIdentity, name)
		assert.Nil(t, info, name)
	}

	f("valid id_token", nil, testNonce, true)

	f("payload modified after signature", func(srv *oauthtest.Server) { srv.TamperIDToken = true }, testNonce, false)

	f("signed with a key the issuer does not publish", func(srv *oauthtest.Server) { srv.SigningKey = otherKey }, testNonce, false)

	f("expired", func(srv *oauthtest.Server) {
		srv.MutateClaims = func(claims jwt.MapClaims) { claims["exp"] = time.Now().Add(-time.Hour).Unix() }
	}, testNonce, false)

	f("issued for another client", func(srv *oauthtest.Server) {
		srv.MutateClaims = func(claims jwt.MapClaims) { claims["aud"] = "another-client" }
	}, testNonce, false)

	f("issued by another issuer", func(srv *oauthtest.Server) {
		srv.MutateClaims = func(claims jwt.MapClaims) { claims["iss"] = "https://evil.example.com" }
	}, testNonce, false)

	f("nonce of another login", func(srv *oauthtest.Server) {
		srv.MutateClaims = func(claims jwt.MapClaims) { claims["nonce"] = "another-nonce" }
	}, testNonce, false)

	f("no nonce in the id_token", func(srv *oauthtest.Server) {
		srv.MutateClaims = func(claims jwt.MapClaims) { delete(claims, "nonce") }
	}, testNonce, false)

	f("no nonce expected by the caller", nil, "", false)

	f("no id_token at all", func(srv *oauthtest.Server) { srv.NoIDToken = true }, testNonce, false)

	f("no subject", func(srv *oauthtest.Server) {
		srv.MutateClaims = func(claims jwt.MapClaims) { claims["sub"] = "" }
	}, testNonce, false)
}

func TestAuthenticate_OIDCUserInfo(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	service := NewService()
	provider := srv.Provider(portainer.OAuthProviderKindCustom)
	provider.Issuer = srv.URL
	provider.UserIdentifier = "preferred_username"
	verifier := oauth2.GenerateVerifier()

	// The user identifier may come from the userinfo endpoint, the verified claims win over it
	srv.Set(func(srv *oauthtest.Server) {
		srv.UserInfo = map[string]any{"sub": "subject-1", "preferred_username": "jdoe", "email": "spoofed@example.com", "email_verified": true}
		srv.EmailVerified = false
	})

	code := login(t, srv, service, &provider, verifier)
	info, err := service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
	require.NoError(t, err)
	assert.Equal(t, "jdoe", info.Username)
	assert.Equal(t, "test-oauth-user@example.com", info.Email)
	assert.False(t, info.EmailVerified)

	// A resource endpoint without "sub" (Microsoft Graph) completes the id_token with the user identifier,
	// but its e-mail is never taken, verified or not
	srv.Set(func(srv *oauthtest.Server) {
		srv.UserInfo = map[string]any{"preferred_username": "jdoe", "email": "spoofed@example.com", "email_verified": true}
		srv.MutateClaims = func(claims jwt.MapClaims) {
			delete(claims, "email")
			delete(claims, "email_verified")
		}
	})

	code = login(t, srv, service, &provider, verifier)
	info, err = service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
	require.NoError(t, err)
	assert.Equal(t, "jdoe", info.Username)
	assert.Empty(t, info.Email)
	assert.False(t, info.EmailVerified)

	srv.Set(func(srv *oauthtest.Server) { srv.MutateClaims = nil })

	// A userinfo response about someone else is refused
	srv.Set(func(srv *oauthtest.Server) {
		srv.UserInfo = map[string]any{"sub": "someone-else", "preferred_username": "admin"}
	})

	code = login(t, srv, service, &provider, verifier)
	_, err = service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
	require.ErrorIs(t, err, ErrInvalidIdentity)
}

func TestAuthenticate_IssuerRequiredForOIDCKinds(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	provider := srv.Provider(portainer.OAuthProviderKindMicrosoft)
	provider.Issuer = ""

	_, err := NewService().Authenticate(t.Context(), &provider, oauthtest.Code, oauth2.GenerateVerifier(), testNonce)
	require.Error(t, err)
}

func TestAuthenticate_GitHub(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	service := NewService()
	provider := srv.Provider(portainer.OAuthProviderKindGitHub)
	verifier := oauth2.GenerateVerifier()

	authenticate := func() *portainer.OAuthUserInfo {
		code := login(t, srv, service, &provider, verifier)
		info, err := service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
		require.NoError(t, err)

		return info
	}

	// The subject is the numeric account id, the profile e-mail is not trusted
	info := authenticate()
	assert.Equal(t, "4242", info.Subject)
	assert.Equal(t, "test-oauth-user", info.Username)
	assert.Empty(t, info.Email)
	assert.False(t, info.EmailVerified)

	// An unverified primary address is not an e-mail either
	srv.Set(func(srv *oauthtest.Server) {
		srv.GitHubEmails = []map[string]any{
			{"email": "unverified@example.com", "primary": true, "verified": false},
			{"email": "secondary@example.com", "primary": false, "verified": true},
		}
	})

	info = authenticate()
	assert.Empty(t, info.Email)
	assert.False(t, info.EmailVerified)

	// The verified primary address is
	srv.Set(func(srv *oauthtest.Server) {
		srv.GitHubEmails = []map[string]any{
			{"email": "secondary@example.com", "primary": false, "verified": true},
			{"email": "primary@example.com", "primary": true, "verified": true},
		}
	})

	info = authenticate()
	assert.Equal(t, "primary@example.com", info.Email)
	assert.True(t, info.EmailVerified)

	// An id_token is never read for GitHub, even a forged one
	srv.Set(func(srv *oauthtest.Server) { srv.TamperIDToken = true })
	assert.Equal(t, "4242", authenticate().Subject)

	// Without account id there is no identity
	srv.Set(func(srv *oauthtest.Server) { srv.UserInfo = map[string]any{"login": "octocat"} })

	code := login(t, srv, service, &provider, verifier)
	_, err := service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
	require.ErrorIs(t, err, ErrInvalidIdentity)
}

func TestAuthenticate_PlainOAuth2(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	service := NewService()
	provider := srv.Provider(portainer.OAuthProviderKindCustom)
	verifier := oauth2.GenerateVerifier()

	// The id_token of a provider without issuer cannot be verified and is ignored, forged or not
	srv.Set(func(srv *oauthtest.Server) { srv.TamperIDToken = true })

	code := login(t, srv, service, &provider, verifier)
	info, err := service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
	require.NoError(t, err)
	assert.Equal(t, "test-oauth-user", info.Username)
	assert.Equal(t, "test-oauth-user", info.Subject)

	// The subject of such a provider is a name: the same account returned with another letter case is the
	// same subject (the username lookup this replaces folded case too)
	srv.Set(func(srv *oauthtest.Server) { srv.Username = "Test-OAuth-User" })

	code = login(t, srv, service, &provider, verifier)
	info, err = service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
	require.NoError(t, err)
	assert.Equal(t, "Test-OAuth-User", info.Username)
	assert.Equal(t, "test-oauth-user", info.Subject)

	// A name is cleaned before it can become a username
	srv.Set(func(srv *oauthtest.Server) { srv.Username = "  padded  " })

	code = login(t, srv, service, &provider, verifier)
	info, err = service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
	require.NoError(t, err)
	assert.Equal(t, "padded", info.Username)

	for _, name := range []string{"with\nnewline", "nul\u0000", strings.Repeat("a", maxUsernameLength+1), "   "} {
		srv.Set(func(srv *oauthtest.Server) { srv.Username = name })

		code = login(t, srv, service, &provider, verifier)
		_, err = service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
		require.ErrorIs(t, err, ErrInvalidIdentity, "%q", name)
	}

	srv.Set(func(srv *oauthtest.Server) { srv.Username = "test-oauth-user" })

	// The user identifier must be in the resource
	provider.UserIdentifier = "missing"

	code = login(t, srv, service, &provider, verifier)
	_, err = service.Authenticate(t.Context(), &provider, code, verifier, testNonce)
	require.ErrorIs(t, err, ErrInvalidIdentity)
}

func Test_getResource(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	resourceURI := srv.URL + "/userinfo"

	_, err := GetResource(t.Context(), "", resourceURI)
	require.Error(t, err, "getResource should fail if access token is not provided in auth bearer header")

	_, err = GetResource(t.Context(), "incorrect-token", resourceURI)
	require.Error(t, err, "getResource should fail if incorrect access token provided in auth bearer header")

	_, err = GetResource(t.Context(), oauthtest.AccessToken, resourceURI)
	require.NoError(t, err, "getResource should succeed if correct access token provided in auth bearer header")
}

func Test_getResource_malformedContentType(t *testing.T) {
	t.Parallel()
	body := `{"username":"test-oauth-user"}`

	tests := []struct {
		name        string
		contentType string
	}{
		{
			name:        "duplicate mime types separated by comma",
			contentType: "application/json; charset=utf-8, application/json",
		},
		{
			name:        "missing mime type with only parameters",
			contentType: "; charset=utf-8",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			result, err := GetResource(t.Context(), "any-token", srv.URL)
			require.NoError(t, err, "GetResource should succeed despite malformed Content-Type header")
			assert.Equal(t, "test-oauth-user", result["username"])
		})
	}
}
