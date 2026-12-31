package oauth

import (
	"context"
	"crypto/subtle"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/pkg/namefold"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/pkg/errors"
	"github.com/rs/zerolog/log"
	"github.com/segmentio/encoding/json"
	"golang.org/x/oauth2"
)

// ErrInvalidIdentity is returned when the provider answered but the identity it asserts cannot be trusted
// (missing, tampered or expired id_token, wrong audience, nonce mismatch, no usable user identifier...)
var ErrInvalidIdentity = errors.New("the identity returned by the OAuth provider was rejected")

const maxResponseSize = 1 << 20

// Service represents a service used to authenticate users against an authorization server
type Service struct {
	mu            sync.Mutex
	oidcProviders map[string]*oidc.Provider
}

// NewService returns a pointer to a new instance of this service
func NewService() *Service {
	return &Service{oidcProviders: make(map[string]*oidc.Provider)}
}

// AuthCodeURL builds the authorization request URL for a provider. The state and the PKCE verifier are
// generated and kept by the caller; the nonce is only sent to OpenID Connect providers.
func (*Service) AuthCodeURL(provider *portainer.OAuthProvider, state, codeVerifier, nonce string) string {
	options := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(codeVerifier)}

	if IsOIDC(provider) {
		options = append(options, oidc.Nonce(nonce))
	}

	// Control prompt=login param according to the SSO setting
	if !provider.SSO {
		options = append(options, oauth2.SetAuthURLParam("prompt", "login"))
	}

	return buildConfig(provider).AuthCodeURL(state, options...)
}

// Authenticate exchanges an authorization code for tokens and returns the identity asserted by the provider.
//   - OpenID Connect providers (an issuer is set): the id_token is verified against the issuer JWKS.
//   - GitHub: the identity is read from the GitHub API, the e-mail only from the verified primary address.
//   - Other providers: the identity is read from the resource endpoint; an id_token, if any, is ignored
//     because it cannot be verified without an issuer.
func (service *Service) Authenticate(ctx context.Context, provider *portainer.OAuthProvider, code, codeVerifier, nonce string) (*portainer.OAuthUserInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	if RequiresIssuer(provider.Kind) && provider.Issuer == "" {
		return nil, errors.New("an issuer is required for this OAuth provider")
	}

	token, err := GetOAuthToken(ctx, code, codeVerifier, provider)
	if err != nil {
		log.Error().Err(err).Msg("failed retrieving oauth token")

		return nil, err
	}

	var info *portainer.OAuthUserInfo

	switch {
	case IsOIDC(provider):
		info, err = service.authenticateOIDC(ctx, token, provider, nonce)
	case provider.Kind == portainer.OAuthProviderKindGitHub:
		info, err = authenticateGitHub(ctx, token, provider)
	default:
		info, err = authenticateOAuth2(ctx, token, provider)
	}

	if err != nil {
		log.Error().Err(err).Str("provider", provider.ID).Msg("failed retrieving the oauth identity")

		return nil, err
	}

	return info, nil
}

// GetOAuthToken exchanges the authorization code, proving possession of the PKCE verifier
func GetOAuthToken(ctx context.Context, code, codeVerifier string, provider *portainer.OAuthProvider) (*oauth2.Token, error) {
	unescapedCode, err := url.QueryUnescape(code)
	if err != nil {
		return nil, err
	}

	return buildConfig(provider).Exchange(ctx, unescapedCode, oauth2.VerifierOption(codeVerifier))
}

func (service *Service) authenticateOIDC(ctx context.Context, token *oauth2.Token, provider *portainer.OAuthProvider, nonce string) (*portainer.OAuthUserInfo, error) {
	oidcProvider, err := service.oidcProvider(ctx, provider.Issuer)
	if err != nil {
		return nil, errors.Wrap(err, "failed to discover the OpenID Connect issuer")
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, errors.Wrap(ErrInvalidIdentity, "the token response has no id_token")
	}

	// Verifies the signature against the issuer JWKS, and iss, aud and exp
	idToken, err := oidcProvider.Verifier(&oidc.Config{ClientID: provider.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return nil, errors.Wrap(ErrInvalidIdentity, err.Error())
	}

	if nonce == "" || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(nonce)) != 1 {
		return nil, errors.Wrap(ErrInvalidIdentity, "id_token nonce mismatch")
	}

	if idToken.Subject == "" {
		return nil, errors.Wrap(ErrInvalidIdentity, "id_token has no subject")
	}

	claims := make(map[string]any)
	if err := idToken.Claims(&claims); err != nil {
		return nil, errors.Wrap(ErrInvalidIdentity, err.Error())
	}

	if provider.ResourceURI != "" {
		resource, err := GetResource(ctx, token.AccessToken, provider.ResourceURI)
		if err != nil {
			return nil, errors.Wrap(err, "failed retrieving resource")
		}

		// OIDC Core 5.3.2: a UserInfo response for another subject must not be used
		if sub, ok := resource["sub"].(string); ok && sub != idToken.Subject {
			return nil, errors.Wrap(ErrInvalidIdentity, "userinfo subject does not match the id_token subject")
		}

		// The resource endpoint only completes the id_token (typically with the user identifier): the
		// verified claims take precedence, and the e-mail and its verification are only ever read from
		// the id_token. Some resource endpoints (Microsoft Graph) carry no "sub" to tie them to it.
		delete(resource, "email")
		delete(resource, "email_verified")
		maps.Copy(resource, claims)
		claims = resource
	}

	username, err := GetUsername(claims, provider.UserIdentifier)
	if err != nil {
		return nil, errors.Wrap(ErrInvalidIdentity, err.Error())
	}

	email, _ := claims["email"].(string)

	return &portainer.OAuthUserInfo{
		Subject:       idToken.Subject,
		Username:      username,
		Email:         email,
		EmailVerified: email != "" && isTrue(claims["email_verified"]),
	}, nil
}

// authenticateGitHub identifies the user through the GitHub API. GitHub is OAuth2, not OpenID Connect:
// the stable subject is the numeric account id (the login can be renamed and reused), and the only
// e-mail that is trusted is the primary address GitHub reports as verified.
func authenticateGitHub(ctx context.Context, token *oauth2.Token, provider *portainer.OAuthProvider) (*portainer.OAuthUserInfo, error) {
	user, err := GetResource(ctx, token.AccessToken, provider.ResourceURI)
	if err != nil {
		return nil, errors.Wrap(err, "failed retrieving the GitHub user")
	}

	id, ok := user["id"].(float64)
	if !ok || id <= 0 {
		return nil, errors.Wrap(ErrInvalidIdentity, "the GitHub user has no id")
	}

	username, err := GetUsername(user, provider.UserIdentifier)
	if err != nil {
		return nil, errors.Wrap(ErrInvalidIdentity, err.Error())
	}

	info := &portainer.OAuthUserInfo{
		Subject:  strconv.FormatInt(int64(id), 10),
		Username: username,
	}

	if len(provider.AllowedGitHubOrganizations) > 0 {
		// The login, whatever claim is used as Portainer username
		login, ok := user["login"].(string)
		if !ok || login == "" {
			return nil, errors.Wrap(ErrInvalidIdentity, "the GitHub user has no login")
		}

		info.GitHubOrganizationMember, err = isGitHubOrganizationMember(ctx, token.AccessToken, provider.ResourceURI, login, provider.AllowedGitHubOrganizations)
		if err != nil {
			return nil, err
		}
	}

	// The e-mail of the profile (user["email"]) is deliberately ignored: nothing says it is verified
	email, err := gitHubVerifiedPrimaryEmail(ctx, token.AccessToken, provider.ResourceURI)
	if err != nil {
		log.Warn().Err(err).Msg("unable to retrieve the GitHub e-mail addresses (is the user:email scope granted?), continuing without a verified e-mail")
	}

	if email != "" {
		info.Email = email
		info.EmailVerified = true
	}

	return info, nil
}

func gitHubVerifiedPrimaryEmail(ctx context.Context, accessToken, userURI string) (string, error) {
	u, err := url.Parse(userURI)
	if err != nil {
		return "", err
	}

	u.Path = strings.TrimSuffix(u.Path, "/") + "/emails"

	body, _, err := fetch(ctx, accessToken, u.String())
	if err != nil {
		return "", err
	}

	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}

	if err := json.Unmarshal(body, &emails); err != nil {
		return "", err
	}

	for _, e := range emails {
		if e.Primary && e.Verified {
			return e.Email, nil
		}
	}

	return "", nil
}

// authenticateOAuth2 handles providers without an issuer. There is no standard subject, so the value of
// the user identifier is the subject.
func authenticateOAuth2(ctx context.Context, token *oauth2.Token, provider *portainer.OAuthProvider) (*portainer.OAuthUserInfo, error) {
	resource, err := GetResource(ctx, token.AccessToken, provider.ResourceURI)
	if err != nil {
		return nil, errors.Wrap(err, "failed retrieving resource")
	}

	username, err := GetUsername(resource, provider.UserIdentifier)
	if err != nil {
		return nil, errors.Wrap(ErrInvalidIdentity, err.Error())
	}

	email, _ := resource["email"].(string)

	return &portainer.OAuthUserInfo{
		// A name, not an opaque identifier: it is folded like usernames are, so that the same account
		// returned with another letter case is the same subject. Subjects of OpenID Connect providers
		// ("sub") and of GitHub (the account id) are compared byte for byte.
		Subject:       namefold.ToLower(username),
		Username:      username,
		Email:         email,
		EmailVerified: email != "" && isTrue(resource["email_verified"]),
	}, nil
}

// oidcProvider returns the discovered issuer, which caches the JWKS. Discovery runs outside the lock, so
// that an issuer that is slow or down does not hold up the logins of the others; two first logins may
// both discover, the first result is kept.
func (service *Service) oidcProvider(ctx context.Context, issuer string) (*oidc.Provider, error) {
	service.mu.Lock()
	p, ok := service.oidcProviders[issuer]
	service.mu.Unlock()

	if ok {
		return p, nil
	}

	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}

	service.mu.Lock()
	defer service.mu.Unlock()

	if existing, ok := service.oidcProviders[issuer]; ok {
		return existing, nil
	}

	service.oidcProviders[issuer] = p

	return p, nil
}

func isTrue(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return b == "true"
	}

	return false
}

// GetResource fetches the user resource with the access token and decodes it as JSON or as a form
func GetResource(ctx context.Context, token string, resourceURI string) (map[string]any, error) {
	body, originalContentType, err := fetch(ctx, token, resourceURI)
	if err != nil {
		return nil, err
	}

	// Some OAuth providers (e.g. Cloudflare Access) return malformed Content-Type headers
	// (e.g. "application/json; charset=utf-8, application/json") that mime.ParseMediaType
	// cannot parse. We intentionally ignore that error: if parsing fails, content is empty,
	// the urlencoded branch is skipped, and json.Unmarshal below acts as the final validator.
	content, _, err := mime.ParseMediaType(originalContentType)
	if err != nil {
		log.Debug().
			Err(err).
			Str("context", "OAuthResourceFetch").
			Str("original_content_type", originalContentType).
			Str("parsed_content_type", content).
			Msg("Failed to parse Content-Type header from resource endpoint, falling back to JSON")
	}

	if content == "application/x-www-form-urlencoded" || content == "text/plain" {
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}

		datamap := make(map[string]any)
		for k, v := range values {
			if len(v) == 0 {
				datamap[k] = ""
			} else {
				datamap[k] = v[0]
			}
		}

		return datamap, nil
	}

	var datamap map[string]any
	if err = json.Unmarshal(body, &datamap); err != nil {
		return nil, err
	}

	return datamap, nil
}

func fetch(ctx context.Context, token string, uri string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, "", err
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Warn().Err(err).Msg("failed to close response body")
		}
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, "", err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, "", &oauth2.RetrieveError{
			Response: resp,
			Body:     body,
		}
	}

	return body, resp.Header.Get("Content-Type"), nil
}

func buildConfig(provider *portainer.OAuthProvider) *oauth2.Config {
	scopes := SplitScopes(provider.Scopes)
	if IsOIDC(provider) && !slices.Contains(scopes, oidc.ScopeOpenID) {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}

	if len(provider.AllowedGitHubOrganizations) > 0 {
		scopes = withGitHubOrgScope(scopes)
	}

	return &oauth2.Config{
		ClientID:     provider.ClientID,
		ClientSecret: provider.ClientSecret,
		RedirectURL:  provider.RedirectURI,
		Scopes:       scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:   provider.AuthorizationURI,
			TokenURL:  provider.AccessTokenURI,
			AuthStyle: provider.AuthStyle,
		},
	}
}

// SplitScopes accepts scopes separated by spaces or commas
func SplitScopes(scopes string) []string {
	return strings.FieldsFunc(scopes, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
}
