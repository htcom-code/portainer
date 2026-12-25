package oauth

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	portainer "github.com/portainer/portainer/api"

	"github.com/pkg/errors"
	"golang.org/x/oauth2"
)

const (
	// LegacyProviderID is the identifier of the provider created from a single OAuth configuration
	LegacyProviderID = "default"

	// GoogleIssuer is the OpenID Connect issuer of Google accounts
	GoogleIssuer = "https://accounts.google.com"

	maxProviders      = 20
	maxProviderIDLen  = 63
	maxProviderName   = 64
	loginPathTemplate = "api/auth/oauth/%s/login"
)

var (
	providerIDRegexp  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	emailDomainRegexp = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

// IsOIDC tells whether the id_token of the provider is verified. GitHub is OAuth2 only, whatever the issuer.
func IsOIDC(provider *portainer.OAuthProvider) bool {
	return provider.Issuer != "" && provider.Kind != portainer.OAuthProviderKindGitHub
}

// RequiresIssuer tells whether a kind of provider is always OpenID Connect
func RequiresIssuer(kind portainer.OAuthProviderKind) bool {
	return kind == portainer.OAuthProviderKindGoogle || kind == portainer.OAuthProviderKindMicrosoft
}

// LoginPath returns the path, relative to the application root, that starts the login flow of a provider.
// It is relative so that it keeps working when Portainer is served under a sub-path.
func LoginPath(providerID string) string {
	return fmt.Sprintf(loginPathTemplate, url.PathEscape(providerID))
}

// FindProvider returns the provider with the given identifier, or nil
func FindProvider(providers []portainer.OAuthProvider, id string) *portainer.OAuthProvider {
	for i := range providers {
		if providers[i].ID == id {
			return &providers[i]
		}
	}

	return nil
}

// EffectiveInternalAuthPolicy maps an unset policy to the behaviour that predates the setting:
// while OAuth is active only the initial administrator signs in with a password.
func EffectiveInternalAuthPolicy(policy portainer.InternalAuthPolicy) portainer.InternalAuthPolicy {
	switch policy {
	case portainer.InternalAuthPolicyEveryone, portainer.InternalAuthPolicyAdmins:
		return policy
	}

	return portainer.InternalAuthPolicyNobody
}

// ValidInternalAuthPolicy tells whether the value is one of the known policies
func ValidInternalAuthPolicy(policy portainer.InternalAuthPolicy) bool {
	switch policy {
	case portainer.InternalAuthPolicyEveryone, portainer.InternalAuthPolicyAdmins, portainer.InternalAuthPolicyNobody:
		return true
	}

	return false
}

// InternalLoginAllowed tells whether a user may sign in with a password under the given settings.
// The initial administrator (user 1) is always allowed: it is the recovery path when a provider is
// misconfigured or unreachable.
func InternalLoginAllowed(settings *portainer.Settings, user *portainer.User) bool {
	if user.ID == 1 || settings.AuthenticationMethod == portainer.AuthenticationInternal {
		return true
	}

	if settings.AuthenticationMethod != portainer.AuthenticationOAuth {
		return false
	}

	switch EffectiveInternalAuthPolicy(settings.InternalAuthPolicy) {
	case portainer.InternalAuthPolicyEveryone:
		return true
	case portainer.InternalAuthPolicyAdmins:
		return user.Role == portainer.AdministratorRole
	}

	return false
}

// ProviderFromLegacy converts a single OAuth configuration into the entry it becomes in the provider list.
// The flow stays what it was for that configuration (identity read from the resource endpoint, users
// matched by username) so that nobody is locked out by the conversion; GitHub is the exception because
// its API gives a stable account id for the same request.
func ProviderFromLegacy(legacy portainer.OAuthSettings) portainer.OAuthProvider {
	provider := portainer.OAuthProvider{
		ID:                  LegacyProviderID,
		Name:                "OAuth",
		Kind:                portainer.OAuthProviderKindCustom,
		ExistingUserMatch:   portainer.OAuthUserMatchUsername,
		AllowedEmailDomains: []string{},
	}

	switch {
	case strings.Contains(legacy.AuthorizationURI, "login.microsoftonline.com"):
		provider.Name = "Microsoft"
	case strings.Contains(legacy.AuthorizationURI, "accounts.google.com"):
		provider.Name = "Google"
	case strings.Contains(legacy.AuthorizationURI, "github.com"):
		provider.Name = "GitHub"
		provider.Kind = portainer.OAuthProviderKindGitHub
	}

	applyLegacy(&provider, legacy)

	return provider
}

func applyLegacy(provider *portainer.OAuthProvider, legacy portainer.OAuthSettings) {
	provider.ClientID = legacy.ClientID
	provider.ClientSecret = legacy.ClientSecret
	provider.AccessTokenURI = legacy.AccessTokenURI
	provider.AuthorizationURI = legacy.AuthorizationURI
	provider.ResourceURI = legacy.ResourceURI
	provider.RedirectURI = legacy.RedirectURI
	provider.UserIdentifier = legacy.UserIdentifier
	provider.Scopes = legacy.Scopes
	provider.OAuthAutoCreateUsers = legacy.OAuthAutoCreateUsers
	provider.DefaultTeamID = legacy.DefaultTeamID
	provider.SSO = legacy.SSO
	provider.LogoutURI = legacy.LogoutURI
	provider.AuthStyle = legacy.AuthStyle
}

// IsLegacyConfigured tells whether a single OAuth configuration holds anything worth converting
func IsLegacyConfigured(legacy portainer.OAuthSettings) bool {
	return legacy.ClientID != "" || legacy.AuthorizationURI != "" || legacy.AccessTokenURI != ""
}

// ApplyLegacySettings reflects a write of the single OAuth configuration (older API clients) on the
// provider list: it updates the first provider, or creates it.
func ApplyLegacySettings(settings *portainer.Settings) {
	if len(settings.OAuthProviders) == 0 {
		if IsLegacyConfigured(settings.OAuthSettings) {
			settings.OAuthProviders = []portainer.OAuthProvider{ProviderFromLegacy(settings.OAuthSettings)}
		}

		return
	}

	applyLegacy(&settings.OAuthProviders[0], settings.OAuthSettings)
}

// SyncLegacySettings mirrors the first provider into the single OAuth configuration, which older API
// clients still read. The kubeconfig signing key stored there is kept.
func SyncLegacySettings(settings *portainer.Settings) {
	kubeSecretKey := settings.OAuthSettings.KubeSecretKey

	settings.OAuthSettings = portainer.OAuthSettings{SSO: true}

	if len(settings.OAuthProviders) > 0 {
		first := settings.OAuthProviders[0]
		settings.OAuthSettings = portainer.OAuthSettings{
			ClientID:             first.ClientID,
			ClientSecret:         first.ClientSecret,
			AccessTokenURI:       first.AccessTokenURI,
			AuthorizationURI:     first.AuthorizationURI,
			ResourceURI:          first.ResourceURI,
			RedirectURI:          first.RedirectURI,
			UserIdentifier:       first.UserIdentifier,
			Scopes:               first.Scopes,
			OAuthAutoCreateUsers: first.OAuthAutoCreateUsers,
			DefaultTeamID:        first.DefaultTeamID,
			SSO:                  first.SSO,
			LogoutURI:            first.LogoutURI,
			AuthStyle:            first.AuthStyle,
		}
	}

	settings.OAuthSettings.KubeSecretKey = kubeSecretKey
}

// NormalizeProviders validates a provider list received from the API and fills what the server owns:
// identifiers of new entries, the client secret of entries that did not resend it, defaults.
func NormalizeProviders(providers []portainer.OAuthProvider, existing []portainer.OAuthProvider) ([]portainer.OAuthProvider, error) {
	if len(providers) > maxProviders {
		return nil, fmt.Errorf("at most %d OAuth providers are supported", maxProviders)
	}

	result := make([]portainer.OAuthProvider, 0, len(providers))
	ids := make(map[string]struct{}, len(providers))
	names := make(map[string]struct{}, len(providers))

	for _, provider := range providers {
		provider.Name = strings.TrimSpace(provider.Name)
		provider.Issuer = strings.TrimSpace(provider.Issuer)

		if provider.Kind == "" {
			provider.Kind = portainer.OAuthProviderKindCustom
		}

		if provider.Kind == portainer.OAuthProviderKindGoogle && provider.Issuer == "" {
			provider.Issuer = GoogleIssuer
		}

		if provider.Kind == portainer.OAuthProviderKindGitHub {
			provider.Issuer = ""
			if provider.UserIdentifier == "" {
				provider.UserIdentifier = "login"
			}
		}

		if provider.ExistingUserMatch == "" {
			provider.ExistingUserMatch = portainer.OAuthUserMatchNone
		}

		domains, err := normalizeDomains(provider.AllowedEmailDomains)
		if err != nil {
			return nil, errors.Wrapf(err, "OAuth provider %q", provider.Name)
		}
		provider.AllowedEmailDomains = domains

		if err := validateProvider(&provider); err != nil {
			return nil, errors.Wrapf(err, "OAuth provider %q", provider.Name)
		}

		if provider.ID == "" {
			id, err := newProviderID(provider.Kind, ids, existing)
			if err != nil {
				return nil, err
			}
			provider.ID = id
		}

		if len(provider.ID) > maxProviderIDLen || !providerIDRegexp.MatchString(provider.ID) {
			return nil, fmt.Errorf("invalid OAuth provider identifier %q", provider.ID)
		}

		if _, ok := ids[provider.ID]; ok {
			return nil, fmt.Errorf("duplicate OAuth provider identifier %q", provider.ID)
		}
		ids[provider.ID] = struct{}{}

		foldedName := strings.ToLower(provider.Name)
		if _, ok := names[foldedName]; ok {
			return nil, fmt.Errorf("duplicate OAuth provider name %q", provider.Name)
		}
		names[foldedName] = struct{}{}

		// The secret is never sent back to clients, so an empty secret means "unchanged"
		if provider.ClientSecret == "" {
			if previous := FindProvider(existing, provider.ID); previous != nil {
				provider.ClientSecret = previous.ClientSecret
			}
		}

		result = append(result, provider)
	}

	return result, nil
}

func validateProvider(provider *portainer.OAuthProvider) error {
	if provider.Name == "" || len(provider.Name) > maxProviderName {
		return fmt.Errorf("a name of at most %d characters is required", maxProviderName)
	}

	switch provider.Kind {
	case portainer.OAuthProviderKindGoogle, portainer.OAuthProviderKindGitHub, portainer.OAuthProviderKindMicrosoft, portainer.OAuthProviderKindCustom:
	default:
		return errors.New("invalid kind. Value must be one of: google, github, microsoft, custom")
	}

	switch provider.ExistingUserMatch {
	case portainer.OAuthUserMatchNone, portainer.OAuthUserMatchVerifiedEmail, portainer.OAuthUserMatchUsername:
	default:
		return errors.New("invalid existing user matching. Value must be one of: none, verified_email, username")
	}

	if provider.AuthStyle < oauth2.AuthStyleAutoDetect || provider.AuthStyle > oauth2.AuthStyleInHeader {
		return errors.New("invalid OAuth AuthStyle")
	}

	if provider.ClientID == "" {
		return errors.New("a client ID is required")
	}

	if provider.UserIdentifier == "" {
		return errors.New("a user identifier is required")
	}

	if RequiresIssuer(provider.Kind) && provider.Issuer == "" {
		return errors.New("an issuer is required for this kind of provider")
	}

	required := map[string]string{
		"authorization URL": provider.AuthorizationURI,
		"access token URL":  provider.AccessTokenURI,
		"redirect URL":      provider.RedirectURI,
	}

	// Without an issuer the identity can only come from the resource endpoint
	if !IsOIDC(provider) {
		required["resource URL"] = provider.ResourceURI
	}

	for _, name := range []string{"authorization URL", "access token URL", "redirect URL", "resource URL"} {
		value, ok := required[name]
		if ok && !isHTTPURL(value) {
			return fmt.Errorf("the %s must be an http(s) URL", name)
		}
	}

	optional := map[string]string{
		"issuer":       provider.Issuer,
		"resource URL": provider.ResourceURI,
		"logout URL":   provider.LogoutURI,
	}

	for _, name := range []string{"issuer", "resource URL", "logout URL"} {
		if value := optional[name]; value != "" && !isHTTPURL(value) {
			return fmt.Errorf("the %s must be an http(s) URL", name)
		}
	}

	return nil
}

func isHTTPURL(value string) bool {
	u, err := url.Parse(value)

	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func normalizeDomains(domains []string) ([]string, error) {
	result := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))

	for _, domain := range domains {
		domain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "@"))
		if domain == "" {
			continue
		}

		if !emailDomainRegexp.MatchString(domain) {
			return nil, fmt.Errorf("invalid e-mail domain %q", domain)
		}

		if _, ok := seen[domain]; ok {
			continue
		}
		seen[domain] = struct{}{}

		result = append(result, domain)
	}

	return result, nil
}

// EmailDomainAllowed tells whether the identity passes the allowed e-mail domains of a provider.
// An unverified e-mail never passes a non-empty list.
func EmailDomainAllowed(provider *portainer.OAuthProvider, info *portainer.OAuthUserInfo) bool {
	if len(provider.AllowedEmailDomains) == 0 {
		return true
	}

	if !info.EmailVerified {
		return false
	}

	at := strings.LastIndex(info.Email, "@")
	if at < 1 {
		return false
	}

	domain := strings.ToLower(info.Email[at+1:])

	for _, allowed := range provider.AllowedEmailDomains {
		if domain == strings.ToLower(allowed) {
			return true
		}
	}

	return false
}

func newProviderID(kind portainer.OAuthProviderKind, taken map[string]struct{}, existing []portainer.OAuthProvider) (string, error) {
	for range 10 {
		suffix := make([]byte, 3)
		if _, err := rand.Read(suffix); err != nil {
			return "", err
		}

		id := string(kind) + "-" + hex.EncodeToString(suffix)
		if _, ok := taken[id]; ok || FindProvider(existing, id) != nil {
			continue
		}

		return id, nil
	}

	return "", errors.New("unable to generate an OAuth provider identifier")
}
