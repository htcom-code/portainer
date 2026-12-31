// Package oauthtest provides a fake OAuth provider for tests. It plays an OpenID Connect issuer
// (discovery, JWKS, signed id_token, userinfo), a plain OAuth 2.0 provider and the GitHub user API.
package oauthtest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"

	"github.com/golang-jwt/jwt/v5"
	"github.com/rs/zerolog/log"
	"github.com/segmentio/encoding/json"
)

const (
	// AccessToken is the access token issued by the fake provider
	AccessToken = "test-token"
	// ClientID is the client registered at the fake provider
	ClientID = "portainer-test-client"
	// Code is the authorization code the fake provider issues
	Code = "valid-code"

	keyID = "test-key"
)

// Server is a fake OAuth provider. The exported fields can be changed between requests to make it misbehave.
type Server struct {
	*httptest.Server

	mu sync.Mutex

	// Key signs the id_tokens and is published in the JWKS
	Key *rsa.PrivateKey
	// SigningKey, when set, signs the id_tokens instead of Key (a key the JWKS does not publish)
	SigningKey *rsa.PrivateKey
	// Subject, Username and Email describe the account that signs in
	Subject       string
	Username      string
	Email         string
	EmailVerified bool
	// MutateClaims changes the id_token claims before they are signed
	MutateClaims func(claims jwt.MapClaims)
	// TamperIDToken rewrites the payload of the id_token after it was signed
	TamperIDToken bool
	// NoIDToken makes the token endpoint answer without id_token
	NoIDToken bool
	// UserInfo, when set, replaces the userinfo/user response
	UserInfo map[string]any
	// GitHubEmails is the answer of the GitHub /user/emails endpoint; nil answers 404
	GitHubEmails []map[string]any
	// GitHubMemberships maps an organization, or organization/team, to the state of the membership;
	// a missing entry answers 404 and a numeric value is answered as that HTTP status
	GitHubMemberships map[string]string

	// What the last authorization request carried
	challenge string
	nonce     string
	// What the last token request carried
	LastVerifier string
}

// NewServer starts a fake provider
func NewServer() *Server {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	s := &Server{
		Key:           key,
		Subject:       "subject-1",
		Username:      "test-oauth-user",
		Email:         "test-oauth-user@example.com",
		EmailVerified: true,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("GET /jwks", s.jwks)
	mux.HandleFunc("GET /authorize", s.authorize)
	mux.HandleFunc("POST /access_token", s.token)
	mux.HandleFunc("GET /userinfo", s.userinfo)
	mux.HandleFunc("GET /user", s.githubUser)
	mux.HandleFunc("GET /user/emails", s.githubEmails)
	mux.HandleFunc("GET /user/memberships/orgs/{org}", s.githubMembership)
	mux.HandleFunc("GET /orgs/{org}/teams/{team}/memberships/{login}", s.githubMembership)

	s.Server = httptest.NewServer(mux)

	return s
}

// Set changes the behaviour of the fake provider, safely with regard to the requests it serves
func (s *Server) Set(change func(s *Server)) {
	s.mu.Lock()
	defer s.mu.Unlock()

	change(s)
}

// Verifier returns the PKCE verifier of the last token request
func (s *Server) Verifier() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.LastVerifier
}

// Provider returns a provider configuration that points at the fake provider
func (s *Server) Provider(kind portainer.OAuthProviderKind) portainer.OAuthProvider {
	provider := portainer.OAuthProvider{
		ID:               string(kind) + "-test",
		Name:             string(kind),
		Kind:             kind,
		ClientID:         ClientID,
		ClientSecret:     "test-secret",
		AuthorizationURI: s.URL + "/authorize",
		AccessTokenURI:   s.URL + "/access_token",
		RedirectURI:      "http://portainer.test/",
		SSO:              true,
	}

	switch kind {
	case portainer.OAuthProviderKindGitHub:
		provider.ResourceURI = s.URL + "/user"
		provider.UserIdentifier = "login"
		provider.Scopes = "read:user user:email"
	case portainer.OAuthProviderKindCustom:
		provider.ResourceURI = s.URL + "/userinfo"
		provider.UserIdentifier = "username"
	default:
		provider.Issuer = s.URL
		provider.UserIdentifier = "email"
		provider.Scopes = "openid email profile"
	}

	return provider
}

// Authorize plays the browser: it follows an authorization request to the provider and returns the
// code and the state the provider sends back to the redirect URL.
func (s *Server) Authorize(authCodeURL string) (code, state string, err error) {
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	resp, err := client.Get(authCodeURL)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()

	location, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		return "", "", err
	}

	return location.Query().Get("code"), location.Query().Get("state"), nil
}

func (s *Server) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"issuer":                                s.URL,
		"authorization_endpoint":                s.URL + "/authorize",
		"token_endpoint":                        s.URL + "/access_token",
		"userinfo_endpoint":                     s.URL + "/userinfo",
		"jwks_uri":                              s.URL + "/jwks",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	public := s.Key.PublicKey

	writeJSON(w, map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"kid": keyID,
			"n":   base64.RawURLEncoding.EncodeToString(public.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(public.E)).Bytes()),
		}},
	})
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	s.mu.Lock()
	s.challenge = query.Get("code_challenge")
	s.nonce = query.Get("nonce")
	s.mu.Unlock()

	if query.Get("client_id") != ClientID || query.Get("response_type") != "code" {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}

	location := query.Get("redirect_uri") + "?code=" + Code + "&state=" + url.QueryEscape(query.Get("state"))
	http.Redirect(w, r, location, http.StatusFound)
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	verifier := r.FormValue("code_verifier")
	s.LastVerifier = verifier

	if r.FormValue("code") != Code {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}

	// RFC 7636 4.6: the verifier must hash to the challenge of the authorization request
	hash := sha256.Sum256([]byte(verifier))
	if s.challenge == "" || verifier == "" || base64.RawURLEncoding.EncodeToString(hash[:]) != s.challenge {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"PKCE verification failed"}`))
		return
	}

	response := map[string]any{
		"token_type":   "Bearer",
		"expires_in":   3600,
		"access_token": AccessToken,
	}

	if !s.NoIDToken {
		response["id_token"] = s.idToken()
	}

	writeJSON(w, response)
}

func (s *Server) idToken() string {
	now := time.Now()

	claims := jwt.MapClaims{
		"iss":            s.URL,
		"aud":            ClientID,
		"sub":            s.Subject,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
		"nonce":          s.nonce,
		"email":          s.Email,
		"email_verified": s.EmailVerified,
		"username":       s.Username,
	}

	if s.MutateClaims != nil {
		s.MutateClaims(claims)
	}

	key := s.Key
	if s.SigningKey != nil {
		key = s.SigningKey
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyID

	signed, err := token.SignedString(key)
	if err != nil {
		panic(err)
	}

	if s.TamperIDToken {
		parts := strings.Split(signed, ".")
		claims["sub"] = "someone-else"
		claims["email"] = "admin@example.com"

		payload, err := json.Marshal(claims)
		if err != nil {
			panic(err)
		}

		parts[1] = base64.RawURLEncoding.EncodeToString(payload)
		signed = strings.Join(parts, ".")
	}

	return signed
}

func authorized(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Authorization") != "Bearer "+AccessToken {
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}

	return true
}

func (s *Server) userinfo(w http.ResponseWriter, r *http.Request) {
	if !authorized(w, r) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.UserInfo != nil {
		writeJSON(w, s.UserInfo)
		return
	}

	writeJSON(w, map[string]any{
		"sub":            s.Subject,
		"username":       s.Username,
		"email":          s.Email,
		"email_verified": s.EmailVerified,
		"groups":         "testing",
	})
}

func (s *Server) githubUser(w http.ResponseWriter, r *http.Request) {
	if !authorized(w, r) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.UserInfo != nil {
		writeJSON(w, s.UserInfo)
		return
	}

	writeJSON(w, map[string]any{
		"id":    4242,
		"login": s.Username,
		// The public profile e-mail, which Portainer must not trust
		"email": s.Email,
	})
}

func (s *Server) githubEmails(w http.ResponseWriter, r *http.Request) {
	if !authorized(w, r) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.GitHubEmails == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	writeJSON(w, s.GitHubEmails)
}

func (s *Server) githubMembership(w http.ResponseWriter, r *http.Request) {
	if !authorized(w, r) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	name := r.PathValue("org")
	if team := r.PathValue("team"); team != "" {
		name += "/" + team

		if r.PathValue("login") != s.Username {
			w.WriteHeader(http.StatusNotFound)
			return
		}
	}

	state, ok := s.GitHubMemberships[name]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	if status, err := strconv.Atoi(state); err == nil {
		w.WriteHeader(status)
		return
	}

	writeJSON(w, map[string]any{"state": state, "role": "member"})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Warn().Err(err).Msg("failed to write response")
	}
}
