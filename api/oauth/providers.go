package oauth

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/publicurl"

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
	loginPathTemplate = "api/auth/oauth/login?provider=%s"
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
	return fmt.Sprintf(loginPathTemplate, url.QueryEscape(providerID))
}

// LogoutURL returns where the browser is sent after the logout of a session opened with the provider.
// For an OpenID Connect provider, when Portainer knows its public URL, the logout URL of the provider is
// completed as an RP-initiated logout request (OpenID Connect RP-Initiated Logout 1.0): the provider is
// asked to send the browser back to Portainer afterwards. Parameters the administrator already wrote
// are left alone, and so is every other kind of provider.
func LogoutURL(provider *portainer.OAuthProvider, publicURL string) string {
	if provider.LogoutURI == "" || !IsOIDC(provider) || !publicurl.IsSet(publicURL) {
		return provider.LogoutURI
	}

	u, err := url.Parse(provider.LogoutURI)
	if err != nil {
		return provider.LogoutURI
	}

	query := u.Query()
	if query.Has("post_logout_redirect_uri") {
		return provider.LogoutURI
	}

	query.Set("post_logout_redirect_uri", publicurl.Resolve(publicURL, ""))
	if !query.Has("client_id") && !query.Has("id_token_hint") {
		query.Set("client_id", provider.ClientID)
	}

	u.RawQuery = query.Encode()

	return u.String()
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
// The flow stays exactly what it was for that configuration: kind custom without issuer (identity read
// from the resource endpoint), users matched by username. Only the name on the button is guessed from the
// host. Turning the entry into a Google, GitHub or Microsoft provider is a decision for the administrator:
// it changes how accounts are identified, see IdentityNamespace.
func ProviderFromLegacy(legacy portainer.OAuthSettings) portainer.OAuthProvider {
	provider := portainer.OAuthProvider{
		ID:                  LegacyProviderID,
		Name:                "OAuth",
		Kind:                portainer.OAuthProviderKindCustom,
		ExistingUserMatch:   portainer.OAuthUserMatchUsername,
		AllowedEmailDomains: []string{},

		AllowedGitHubOrganizations: []string{},
	}

	host := ""
	if u, err := url.Parse(legacy.AuthorizationURI); err == nil {
		host = strings.ToLower(u.Hostname())
	}

	switch host {
	case "login.microsoftonline.com":
		provider.Name = "Microsoft"
	case "accounts.google.com":
		provider.Name = "Google"
	case "github.com":
		provider.Name = "GitHub"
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

// LegacyChanged tells whether a single OAuth configuration received from an older API client differs from
// the mirror of the first provider. Such clients send back what they read, without the secret, whenever
// they save any setting: that must not be taken for an edit of the provider.
func LegacyChanged(received, stored portainer.OAuthSettings) bool {
	if received.ClientSecret == "" {
		received.ClientSecret = stored.ClientSecret
	}

	received.KubeSecretKey, stored.KubeSecretKey = nil, nil

	return received.ClientID != stored.ClientID ||
		received.ClientSecret != stored.ClientSecret ||
		received.AccessTokenURI != stored.AccessTokenURI ||
		received.AuthorizationURI != stored.AuthorizationURI ||
		received.ResourceURI != stored.ResourceURI ||
		received.RedirectURI != stored.RedirectURI ||
		received.UserIdentifier != stored.UserIdentifier ||
		received.Scopes != stored.Scopes ||
		received.OAuthAutoCreateUsers != stored.OAuthAutoCreateUsers ||
		received.DefaultTeamID != stored.DefaultTeamID ||
		received.SSO != stored.SSO ||
		received.LogoutURI != stored.LogoutURI ||
		received.AuthStyle != stored.AuthStyle
}

// ProvidersWithLegacy returns the provider list that a write of the single OAuth configuration asks for:
// the first provider edited, or created. The result is a request like any other and must go through
// NormalizeProviders. It returns nil when there is nothing to convert.
func ProvidersWithLegacy(providers []portainer.OAuthProvider, legacy portainer.OAuthSettings) []portainer.OAuthProvider {
	if len(providers) == 0 {
		if !IsLegacyConfigured(legacy) {
			return nil
		}

		return []portainer.OAuthProvider{ProviderFromLegacy(legacy)}
	}

	result := slices.Clone(providers)
	applyLegacy(&result[0], legacy)

	return result
}

// IdentityNamespace describes what the subjects of a provider are relative to. Two configurations with
// the same namespace name the same accounts with the same subjects; when it changes, the identity links
// stored for the provider no longer mean anything and are dropped.
//   - OpenID Connect: the issuer ("sub" is unique within an issuer). For Microsoft also the client,
//     because its subjects are pairwise: the same person has another "sub" for another application.
//   - GitHub: the host of the API (github.com or a GitHub Enterprise Server), the subject being the account id.
//   - Others: the host of the resource endpoint and the claim used as user identifier, which is the subject.
func IdentityNamespace(provider *portainer.OAuthProvider) string {
	switch {
	case IsOIDC(provider) && provider.Kind == portainer.OAuthProviderKindMicrosoft:
		return "oidc|" + strings.TrimSuffix(provider.Issuer, "/") + "|" + provider.ClientID
	case IsOIDC(provider):
		return "oidc|" + strings.TrimSuffix(provider.Issuer, "/")
	case provider.Kind == portainer.OAuthProviderKindGitHub:
		return "github|" + urlHost(provider.ResourceURI)
	}

	return "oauth2|" + urlHost(provider.ResourceURI) + "|" + provider.UserIdentifier
}

func urlHost(value string) string {
	u, err := url.Parse(value)
	if err != nil {
		return ""
	}

	return strings.ToLower(u.Host)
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

	autoLogins := 0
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

		organizations, err := normalizeGitHubOrganizations(provider.AllowedGitHubOrganizations)
		if err != nil {
			return nil, errors.Wrapf(err, "OAuth provider %q", provider.Name)
		}
		provider.AllowedGitHubOrganizations = organizations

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

		// The login screen can only go to one provider by itself
		if provider.AutoLogin {
			if autoLogins++; autoLogins > 1 {
				return nil, errors.New("only one OAuth provider can be used for automatic sign-in")
			}
		}

		foldedName := strings.ToLower(provider.Name)
		if _, ok := names[foldedName]; ok {
			return nil, fmt.Errorf("duplicate OAuth provider name %q", provider.Name)
		}
		names[foldedName] = struct{}{}

		// The secret is never sent back to clients, so an empty secret means "unchanged". Unless the place
		// it is sent to changes: keeping it then would hand the stored secret to another host. The access
		// token URL is the only place the secret goes to; the issuer is only read (discovery and keys).
		if previous := FindProvider(existing, provider.ID); previous != nil && provider.ClientSecret == "" && previous.ClientSecret != "" {
			if urlHost(provider.AccessTokenURI) != urlHost(previous.AccessTokenURI) {
				return nil, fmt.Errorf("OAuth provider %q: the client secret must be entered again when the host of the access token URL changes", provider.Name)
			}

			provider.ClientSecret = previous.ClientSecret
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

	// The redirect URL is Portainer's own address, which may well be plain http on a private network.
	// Nothing is ever fetched from it.
	if !isURL(provider.RedirectURI, true) {
		return errors.New("the redirect URL must be an http(s) URL")
	}

	// Everything exchanged with the provider goes over https; http is only accepted for a loopback address
	providerURLs := []struct {
		name     string
		value    string
		required bool
	}{
		{"authorization URL", provider.AuthorizationURI, true},
		{"access token URL", provider.AccessTokenURI, true},
		// Without an issuer the identity can only come from the resource endpoint
		{"resource URL", provider.ResourceURI, !IsOIDC(provider)},
		{"issuer", provider.Issuer, false},
		{"logout URL", provider.LogoutURI, false},
	}

	for _, u := range providerURLs {
		if u.value == "" && !u.required {
			continue
		}

		if !isURL(u.value, false) {
			return fmt.Errorf("the %s must be an https URL (http is only accepted for a loopback address)", u.name)
		}
	}

	return validateAdmission(provider)
}

// validateAdmission refuses the configurations that would let anyone on the internet in.
// Google and GitHub are public: every account in the world passes their login.
func validateAdmission(provider *portainer.OAuthProvider) error {
	if len(provider.AllowedGitHubOrganizations) > 0 {
		if provider.Kind != portainer.OAuthProviderKindGitHub {
			return errors.New("allowed GitHub organizations can only be used with a GitHub provider")
		}

		// The addresses that tell the memberships are derived from it
		if u, err := url.Parse(provider.ResourceURI); err != nil || !strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), "/user") {
			return errors.New("allowed GitHub organizations need the resource URL of the GitHub API, which ends in /user")
		}
	}

	restricted := len(provider.AllowedEmailDomains) > 0 || len(provider.AllowedGitHubOrganizations) > 0

	switch provider.Kind {
	case portainer.OAuthProviderKindGoogle, portainer.OAuthProviderKindGitHub:
		if provider.OAuthAutoCreateUsers && !restricted {
			return errors.New("automatic user provisioning with this provider would create a user for any account in the world: set allowed e-mail domains (or organizations for GitHub), or turn automatic user provisioning off")
		}

		if provider.ExistingUserMatch == portainer.OAuthUserMatchUsername && !restricted {
			return errors.New("matching users by the user identifier with this provider would let anyone in the world who gets the name of a user sign in as that user: set allowed e-mail domains (or organizations for GitHub), or choose another way to match existing users")
		}
	case portainer.OAuthProviderKindMicrosoft:
		// Microsoft tokens carry no email_verified claim: an e-mail from Microsoft is never verified, so
		// neither a domain list nor e-mail matching could ever pass. Who gets in is decided by the tenant.
		if !isMicrosoftTenantIssuer(provider.Issuer) {
			return errors.New("the issuer of a Microsoft provider must name one tenant (https://login.microsoftonline.com/<tenant id>/v2.0): the tenant is what restricts who can sign in, the common, organizations and consumers endpoints accept any Microsoft account")
		}

		if len(provider.AllowedEmailDomains) > 0 || provider.ExistingUserMatch == portainer.OAuthUserMatchVerifiedEmail {
			return errors.New("Microsoft does not assert that an e-mail address is verified, so allowed e-mail domains and matching by verified e-mail cannot be used with it: restrict access with the tenant of the issuer")
		}
	}

	return nil
}

func isMicrosoftTenantIssuer(issuer string) bool {
	u, err := url.Parse(issuer)
	if err != nil {
		return false
	}

	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segments) != 2 || segments[1] != "v2.0" {
		return false
	}

	switch strings.ToLower(segments[0]) {
	case "", "common", "organizations", "consumers":
		return false
	}

	return true
}

// isURL accepts https URLs, and http URLs when allowHTTP is set or when the host is a loopback address
func isURL(value string, allowHTTP bool) bool {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" {
		return false
	}

	switch u.Scheme {
	case "https":
		return true
	case "http":
		return allowHTTP || isLoopback(u.Hostname())
	}

	return false
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}

	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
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
