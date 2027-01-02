package settings

import (
	"cmp"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/http/handler/mcp"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/internal/edge"
	"github.com/portainer/portainer/api/jwt"
	"github.com/portainer/portainer/api/mcpoauth"
	"github.com/portainer/portainer/api/oauth"
	"github.com/portainer/portainer/api/publicurl"
	"github.com/portainer/portainer/pkg/libhelm"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/response"
	"github.com/portainer/portainer/pkg/libhttp/ssrf"
	"github.com/portainer/portainer/pkg/validate"

	"github.com/pkg/errors"
	"github.com/segmentio/encoding/json"
	"golang.org/x/oauth2"
)

type settingsUpdatePayload struct {
	// URL to a logo that will be displayed on the login page as well as on top of the sidebar. Will use default Portainer logo when value is empty string
	LogoURL *string `example:"https://mycompany.mydomain.tld/logo.png"`
	// A list of label name & value that will be used to hide containers when querying containers
	BlackListedLabels []portainer.Pair
	// Active authentication method for the Portainer instance. Valid values are: 1 for internal, 2 for LDAP, or 3 for oauth
	AuthenticationMethod *int `example:"1"`
	InternalAuthSettings *portainer.InternalAuthSettings
	LDAPSettings         *portainer.LDAPSettings
	OAuthSettings        *portainer.OAuthSettings
	// OAuth providers offered on the login screen. Replaces the whole list; an entry without ID is new,
	// an entry without ClientSecret keeps its secret. When present, OAuthSettings is only read for KubeSecretKey
	OAuthProviders []portainer.OAuthProvider
	// Who may sign in with a username and password when OAuth is active: everyone, admins or nobody
	InternalAuthPolicy *string `example:"nobody"`
	// The address users reach Portainer at: scheme, host and optional path. An empty value removes it
	PublicURL *string `example:"https://gateway.example.com/portainer"`
	// The interval in which environment(endpoint) snapshots are created
	SnapshotInterval *string `example:"5m"`
	// URL to the templates that will be displayed in the UI when navigating to App Templates
	TemplatesURL *string `example:"https://raw.githubusercontent.com/portainer/templates/master/templates.json"`
	// Deployment options for encouraging deployment as code
	GlobalDeploymentOptions  *portainer.GlobalDeploymentOptions // The default check in interval for edge agent (in seconds)
	EdgeAgentCheckinInterval *int                               `example:"5"`
	// Whether edge compute features are enabled
	EnableEdgeComputeFeatures *bool `example:"true"`
	// The duration of a user session
	UserSessionTimeout *string `example:"5m"`
	// The expiry of a Kubeconfig
	KubeconfigExpiry *string `example:"24h" default:"0"`
	// Helm repository URL
	HelmRepositoryURL *string `example:"https://charts.bitnami.com/bitnami"`
	// Kubectl Shell Image
	KubectlShellImage *string `example:"portainer/kubectl-shell:latest"`
	// TrustOnFirstConnect makes Portainer accepting edge agent connection by default
	TrustOnFirstConnect *bool `example:"false"`
	// EnforceEdgeID makes Portainer store the Edge ID instead of accepting anyone
	EnforceEdgeID *bool `example:"false"`
	// EdgePortainerURL is the URL that is exposed to edge agents
	EdgePortainerURL *string `json:"EdgePortainerURL"`
	// ForceSecureCookies forces the Secure attribute on auth cookies regardless of the detected scheme
	ForceSecureCookies *bool `example:"false"`
	// AuditLogRetentionDays is for how many days authentication and activity logs are kept, from 1 to 3650. Older records are removed for good
	AuditLogRetentionDays *int `example:"90"`
	// RecordActivityValues records the values of requests in the activity log. Text is masked, except for names, images and other descriptions
	RecordActivityValues *bool `example:"false"`
	// WebhooksFromPrivateNetworksOnly refuses webhook calls from public addresses. Behind a reverse proxy it needs --trusted-proxies, without which all calls through the proxy are refused
	WebhooksFromPrivateNetworksOnly *bool `example:"false"`
	// EnableMCPServer exposes the Model Context Protocol endpoint at /api/mcp
	EnableMCPServer *bool `example:"false"`
	// MCPSettings configures what the MCP endpoint offers; only the fields that are present are changed
	MCPSettings *mcpSettingsUpdatePayload
}

var (
	errSettingsFromMCP        = errors.New("this setting can only be changed by an administrator directly")
	errMCPOAuthNeedsPublicURL = errors.New("no usable public URL")
)

// protectedFieldIn returns the first protected field that the payload sets,
// or an empty string.
func protectedFieldIn(payload *settingsUpdatePayload, restricted bool) string {
	value := reflect.ValueOf(payload).Elem()

	for _, name := range mcp.RefusedSettingsFields(restricted) {
		if field := value.FieldByName(name); field.IsValid() && !field.IsZero() {
			return name
		}
	}

	return ""
}

type mcpSettingsUpdatePayload struct {
	// AllowWrites serves the tools that change state; when false the endpoint is read-only. With writes allowed a caller can start containers or run commands that print secrets, whatever ExposeSecretValues says
	AllowWrites *bool `example:"true"`
	// EnableProxy serves the docker_proxy and kubernetes_proxy tools
	EnableProxy *bool `example:"true"`
	// ExtraProtection also withholds the tools and settings that concern credentials and sign-in, the files and processes of containers, Kubernetes Secret data, edge keys and webhook tokens
	ExtraProtection *bool `example:"false"`
	// ExposeSecretValues returns environment variable values, and with ExtraProtection Kubernetes Secret data, edge keys and webhook tokens, instead of [REDACTED]; ConfigMaps, Docker configs, stack files, Helm values, container labels and command arguments, logs and non-JSON responses are never redacted
	ExposeSecretValues *bool `example:"false"`
	// DisableGuidance stops the operating guide from being delivered in place of the first tool call of a caller
	DisableGuidance *bool `example:"false"`
	// Profiles selects the groups of tools that are served: BASE, DOCKER, KUBERNETES, GITOPS, EDGE, ADMIN or ALL; an empty list restores the default
	Profiles *[]string `example:"BASE,DOCKER"`
	// ExtraTags adds the operations with these API tags to the profiles
	ExtraTags *[]string `example:"custom_templates,webhooks"`
	// TimeoutSeconds bounds one tool call, up to 3600; 0 restores the default of 120
	TimeoutSeconds *int `example:"120"`
	// MaxResponseCharacters is the length at which the response of a tool is cut, from 1000 to 1000000; 0 restores the default of 50000
	MaxResponseCharacters *int `example:"50000"`
	// GuidanceTTLSeconds is after how long without a call the operating guide is delivered again, up to 604800; 0 restores the default of 1800
	GuidanceTTLSeconds *int `example:"1800"`
	// MaxCallsPerUser is how many tool calls one user may have in progress, up to 1000; 0 restores the default of 16
	MaxCallsPerUser *int `example:"16"`
	// MaxCalls is how many tool calls may be in progress in all, up to 1000; 0 restores the default of 32
	MaxCalls *int `example:"32"`
	// OAuth configures sign-in to the MCP endpoint with OAuth; only the fields that are present are changed
	OAuth *mcpOAuthSettingsUpdatePayload
}

type mcpOAuthSettingsUpdatePayload struct {
	// Enabled serves the OAuth authorization server of the MCP endpoint and accepts its tokens there. It needs a public URL with https
	Enabled *bool `example:"false"`
	// ClientDocumentHosts are the hosts a client may publish its client ID metadata document on; an empty list accepts pre-registered clients only
	ClientDocumentHosts *[]string `example:"claude.ai,vscode.dev"`
	// Clients are the pre-registered clients; the list replaces the stored one
	Clients *[]portainer.MCPOAuthClient
}

func (payload *mcpSettingsUpdatePayload) validateLimits() error {
	for _, limit := range []struct {
		name             string
		value            *int
		minimum, maximum int
	}{
		{"TimeoutSeconds", payload.TimeoutSeconds, 1, 3600},
		{"MaxResponseCharacters", payload.MaxResponseCharacters, 1000, 1_000_000},
		{"GuidanceTTLSeconds", payload.GuidanceTTLSeconds, 1, 7 * 24 * 3600},
		{"MaxCallsPerUser", payload.MaxCallsPerUser, 1, 1000},
		{"MaxCalls", payload.MaxCalls, 1, 1000},
	} {
		if limit.value != nil && *limit.value != 0 && (*limit.value < limit.minimum || *limit.value > limit.maximum) {
			return fmt.Errorf("invalid MCP setting %s: it must be from %d to %d, or 0 for the default", limit.name, limit.minimum, limit.maximum)
		}
	}

	return nil
}

func (payload *settingsUpdatePayload) Validate(r *http.Request) error {
	if payload.MCPSettings != nil && payload.MCPSettings.Profiles != nil {
		if err := mcp.ValidateProfiles(*payload.MCPSettings.Profiles); err != nil {
			return err
		}
	}

	if payload.MCPSettings != nil {
		if err := payload.MCPSettings.validateLimits(); err != nil {
			return err
		}
	}

	if payload.AuthenticationMethod != nil && *payload.AuthenticationMethod != 1 && *payload.AuthenticationMethod != 2 && *payload.AuthenticationMethod != 3 {
		return errors.New("Invalid authentication method value. Value must be one of: 1 (internal), 2 (LDAP/AD) or 3 (OAuth)")
	}

	if payload.LogoURL != nil && *payload.LogoURL != "" && !validate.IsURL(*payload.LogoURL) {
		return errors.New("Invalid logo URL. Must correspond to a valid URL format")
	}

	if payload.TemplatesURL != nil && *payload.TemplatesURL != "" && !validate.IsURL(*payload.TemplatesURL) {
		return errors.New("Invalid external templates URL. Must correspond to a valid URL format")
	}

	if payload.HelmRepositoryURL != nil && *payload.HelmRepositoryURL != "" && !validate.IsURL(*payload.HelmRepositoryURL) {
		return errors.New("Invalid Helm repository URL. Must correspond to a valid URL format")
	}

	if payload.HelmRepositoryURL != nil && *payload.HelmRepositoryURL != "" {
		if err := ssrf.CheckURL(r.Context(), *payload.HelmRepositoryURL); err != nil {
			return errors.New("Invalid Helm repository URL. Must correspond to a valid URL format")
		}
	}

	if payload.UserSessionTimeout != nil {
		if _, err := time.ParseDuration(*payload.UserSessionTimeout); err != nil {
			return errors.New("Invalid user session timeout")
		}
	}

	if payload.KubeconfigExpiry != nil {
		if _, err := time.ParseDuration(*payload.KubeconfigExpiry); err != nil {
			return errors.New("Invalid Kubeconfig Expiry")
		}
	}

	if payload.EdgePortainerURL != nil && *payload.EdgePortainerURL != "" {
		if _, err := edge.ParseHostForEdge(*payload.EdgePortainerURL); err != nil {
			return err
		}
	}

	if payload.InternalAuthPolicy != nil && !oauth.ValidInternalAuthPolicy(portainer.InternalAuthPolicy(*payload.InternalAuthPolicy)) {
		return errors.New("Invalid internal authentication policy. Value must be one of: everyone, admins, nobody")
	}

	if days := payload.AuditLogRetentionDays; days != nil && (*days < 1 || *days > audit.MaxRetentionDays) {
		return errors.New("Invalid audit log retention. Value must be from 1 to " + strconv.Itoa(audit.MaxRetentionDays) + " days")
	}

	if payload.PublicURL != nil {
		if _, err := publicurl.Normalize(*payload.PublicURL); err != nil {
			return err
		}
	}

	if payload.OAuthSettings != nil {
		if payload.OAuthSettings.AuthStyle < oauth2.AuthStyleAutoDetect || payload.OAuthSettings.AuthStyle > oauth2.AuthStyleInHeader {
			return errors.New("Invalid OAuth AuthStyle")
		}

		if payload.OAuthSettings.KubeSecretKey != nil && len(payload.OAuthSettings.KubeSecretKey) < jwt.SecretLen {
			return errors.New("Invalid kubeconfig secret key. Must be at least " + strconv.Itoa(jwt.SecretLen) + " bytes long")
		}
	}

	return nil
}

// @id SettingsUpdate
// @summary Update Portainer settings
// @description Update Portainer settings.
// @description **Access policy**: administrator
// @tags settings
// @security ApiKeyAuth
// @security jwt
// @accept json
// @produce json
// @param body body settingsUpdatePayload true "New settings"
// @success 200 {object} portainer.Settings "Success"
// @failure 400 "Invalid request"
// @failure 500 "Server error"
// @router /settings [put]
func (handler *Handler) settingsUpdate(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	var payload settingsUpdatePayload

	err := json.NewDecoder(r.Body).Decode(&payload)
	if err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	// A caller that reaches the API through the MCP endpoint must not be able
	// to lift the restrictions of that endpoint. With the additional
	// protection of the endpoint it does not change who can authenticate and
	// how either. An administrator changes these settings directly.
	// Checked before validation: a protected field is refused as such,
	// whatever its value.
	if inprocess.IsInProcess(r) {
		if field := protectedFieldIn(&payload, inprocess.IsRestricted(r)); field != "" {
			return httperror.Forbidden("The setting "+field+" cannot be changed through the MCP endpoint", errSettingsFromMCP)
		}
	}

	if err = payload.Validate(r); err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	var settings *portainer.Settings
	if err = handler.DataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		settings, err = handler.updateSettings(tx, payload)

		return err
	}); err != nil {
		return response.TxErrorResponse(err)
	}

	hideFields(settings)
	return response.JSON(w, settings)
}

func (handler *Handler) updateSettings(tx dataservices.DataStoreTx, payload settingsUpdatePayload) (*portainer.Settings, error) {
	settings, err := tx.Settings().Settings()
	if err != nil {
		return nil, httperror.InternalServerError("Unable to retrieve the settings from the database", err)
	}

	mcpOAuthBefore := mcpoauth.ConfigFromSettings(settings)

	if payload.AuthenticationMethod != nil {
		settings.AuthenticationMethod = portainer.AuthenticationMethod(*payload.AuthenticationMethod)
	}

	settings.LogoURL = *cmp.Or(payload.LogoURL, &settings.LogoURL)
	settings.TemplatesURL = *cmp.Or(payload.TemplatesURL, &settings.TemplatesURL)

	// Update the global deployment options, and the environment deployment options if they have changed
	settings.GlobalDeploymentOptions = *cmp.Or(payload.GlobalDeploymentOptions, &settings.GlobalDeploymentOptions)

	if payload.HelmRepositoryURL != nil {
		settings.HelmRepositoryURL = ""
		if *payload.HelmRepositoryURL != "" {
			newHelmRepo := strings.TrimSuffix(strings.ToLower(*payload.HelmRepositoryURL), "/")

			if newHelmRepo != settings.HelmRepositoryURL && newHelmRepo != portainer.DefaultHelmRepositoryURL {
				if err := libhelm.ValidateHelmRepositoryURL(*payload.HelmRepositoryURL, nil); err != nil {
					return nil, httperror.BadRequest("Invalid Helm repository URL. Must correspond to a valid URL format", err)
				}
			}

			settings.HelmRepositoryURL = newHelmRepo
		}
	}

	if payload.BlackListedLabels != nil {
		settings.BlackListedLabels = payload.BlackListedLabels
	}

	if payload.InternalAuthSettings != nil {
		settings.InternalAuthSettings.RequiredPasswordLength = payload.InternalAuthSettings.RequiredPasswordLength
	}

	if payload.LDAPSettings != nil {
		ldapReaderDN := cmp.Or(payload.LDAPSettings.ReaderDN, settings.LDAPSettings.ReaderDN)
		ldapPassword := cmp.Or(payload.LDAPSettings.Password, settings.LDAPSettings.Password)

		settings.LDAPSettings = *payload.LDAPSettings
		settings.LDAPSettings.ReaderDN = ldapReaderDN
		settings.LDAPSettings.Password = ldapPassword
	}

	requestedProviders := payload.OAuthProviders

	if payload.OAuthSettings != nil {
		if payload.OAuthSettings.KubeSecretKey != nil {
			settings.OAuthSettings.KubeSecretKey = payload.OAuthSettings.KubeSecretKey
		}

		// A client that only knows the single configuration is editing the first provider. Such clients
		// also send it back untouched with every other setting they save, which is not an edit.
		if requestedProviders == nil && oauth.LegacyChanged(*payload.OAuthSettings, settings.OAuthSettings) {
			requestedProviders = oauth.ProvidersWithLegacy(settings.OAuthProviders, *payload.OAuthSettings)
		}
	}

	// Both ways of writing the providers go through the same validation
	if requestedProviders != nil {
		providers, err := oauth.NormalizeProviders(requestedProviders, settings.OAuthProviders)
		if err != nil {
			return nil, httperror.BadRequest("Invalid OAuth providers", err)
		}

		// Identity links only mean something for the provider configuration they were created with. They
		// are dropped when the provider is removed, so that a provider reusing its identifier does not
		// inherit them, and when what its subjects are relative to changes (issuer, kind, user identifier
		// of a provider without issuer...): the stored subjects would then name nobody, or somebody else.
		// The users of that provider are linked again at their next login, as on a first login.
		for _, previous := range settings.OAuthProviders {
			current := oauth.FindProvider(providers, previous.ID)
			if current != nil && oauth.IdentityNamespace(current) == oauth.IdentityNamespace(&previous) {
				continue
			}

			if err := tx.OAuthIdentity().DeleteByProviderID(previous.ID); err != nil {
				return nil, httperror.InternalServerError("Unable to remove the identities of an OAuth provider", err)
			}
		}

		settings.OAuthProviders = providers
		oauth.SyncLegacySettings(settings)
	}

	if payload.PublicURL != nil {
		// validated with the payload
		settings.PublicURL, _ = publicurl.Normalize(*payload.PublicURL)
	}

	if payload.InternalAuthPolicy != nil {
		settings.InternalAuthPolicy = portainer.InternalAuthPolicy(*payload.InternalAuthPolicy)
	}

	settings.EnableEdgeComputeFeatures = *cmp.Or(payload.EnableEdgeComputeFeatures, &settings.EnableEdgeComputeFeatures)
	settings.TrustOnFirstConnect = *cmp.Or(payload.TrustOnFirstConnect, &settings.TrustOnFirstConnect)
	settings.EnforceEdgeID = *cmp.Or(payload.EnforceEdgeID, &settings.EnforceEdgeID)
	settings.EdgePortainerURL = *cmp.Or(payload.EdgePortainerURL, &settings.EdgePortainerURL)
	settings.AuditLogRetentionDays = *cmp.Or(payload.AuditLogRetentionDays, &settings.AuditLogRetentionDays)
	settings.RecordActivityValues = *cmp.Or(payload.RecordActivityValues, &settings.RecordActivityValues)
	settings.WebhooksFromPrivateNetworksOnly = *cmp.Or(payload.WebhooksFromPrivateNetworksOnly, &settings.WebhooksFromPrivateNetworksOnly)
	settings.ForceSecureCookies = *cmp.Or(payload.ForceSecureCookies, &settings.ForceSecureCookies)
	settings.EnableMCPServer = *cmp.Or(payload.EnableMCPServer, &settings.EnableMCPServer)

	if mcpPayload := payload.MCPSettings; mcpPayload != nil {
		settings.MCPSettings.AllowWrites = *cmp.Or(mcpPayload.AllowWrites, &settings.MCPSettings.AllowWrites)
		settings.MCPSettings.EnableProxy = *cmp.Or(mcpPayload.EnableProxy, &settings.MCPSettings.EnableProxy)
		settings.MCPSettings.ExposeSecretValues = *cmp.Or(mcpPayload.ExposeSecretValues, &settings.MCPSettings.ExposeSecretValues)
		settings.MCPSettings.DisableGuidance = *cmp.Or(mcpPayload.DisableGuidance, &settings.MCPSettings.DisableGuidance)
		settings.MCPSettings.Profiles = *cmp.Or(mcpPayload.Profiles, &settings.MCPSettings.Profiles)
		settings.MCPSettings.ExtraProtection = *cmp.Or(mcpPayload.ExtraProtection, &settings.MCPSettings.ExtraProtection)
		settings.MCPSettings.ExtraTags = *cmp.Or(mcpPayload.ExtraTags, &settings.MCPSettings.ExtraTags)
		settings.MCPSettings.TimeoutSeconds = *cmp.Or(mcpPayload.TimeoutSeconds, &settings.MCPSettings.TimeoutSeconds)
		settings.MCPSettings.MaxResponseCharacters = *cmp.Or(mcpPayload.MaxResponseCharacters, &settings.MCPSettings.MaxResponseCharacters)
		settings.MCPSettings.GuidanceTTLSeconds = *cmp.Or(mcpPayload.GuidanceTTLSeconds, &settings.MCPSettings.GuidanceTTLSeconds)
		settings.MCPSettings.MaxCallsPerUser = *cmp.Or(mcpPayload.MaxCallsPerUser, &settings.MCPSettings.MaxCallsPerUser)
		settings.MCPSettings.MaxCalls = *cmp.Or(mcpPayload.MaxCalls, &settings.MCPSettings.MaxCalls)

		if oauthPayload := mcpPayload.OAuth; oauthPayload != nil {
			oauth := settings.MCPSettings.OAuth
			oauth.Enabled = *cmp.Or(oauthPayload.Enabled, &oauth.Enabled)
			oauth.ClientDocumentHosts = *cmp.Or(oauthPayload.ClientDocumentHosts, &oauth.ClientDocumentHosts)
			oauth.Clients = *cmp.Or(oauthPayload.Clients, &oauth.Clients)

			oauth, err := mcpoauth.ValidateSettings(oauth)
			if err != nil {
				return nil, httperror.BadRequest(err.Error(), err)
			}

			settings.MCPSettings.OAuth = oauth
		}
	}

	// Issuer and resource are addresses under the public URL, and clients
	// only talk to an authorization server over HTTPS. The two settings are
	// held together whichever of them a request changes: OAuth is not
	// switched on without such a URL, and the URL is not removed or made
	// unusable while OAuth is on.
	changesOAuth := payload.MCPSettings != nil && payload.MCPSettings.OAuth != nil
	if (payload.PublicURL != nil || changesOAuth) && settings.MCPSettings.OAuth.Enabled && !mcpoauth.UsablePublicURL(settings.PublicURL) {
		return nil, httperror.BadRequest("OAuth sign-in to the MCP endpoint needs a public URL that starts with https://", errMCPOAuthNeedsPublicURL)
	}

	// The applications connected to the MCP endpoint were given access to the
	// endpoint at its address, as clients that were accepted then. What the
	// change takes back is removed, so that undoing it later does not bring
	// back access that was meant to end.
	if payload.PublicURL != nil || changesOAuth {
		if err := mcpoauth.ApplyWithdrawals(tx, mcpOAuthBefore, settings); err != nil {
			return nil, httperror.InternalServerError("Unable to disconnect the applications connected to the MCP endpoint", err)
		}
	}

	if payload.SnapshotInterval != nil && *payload.SnapshotInterval != settings.SnapshotInterval {
		if err := handler.updateSnapshotInterval(settings, *payload.SnapshotInterval); err != nil {
			return nil, httperror.InternalServerError("Unable to update snapshot interval", err)
		}
	}

	settings.EdgeAgentCheckinInterval = *cmp.Or(payload.EdgeAgentCheckinInterval, &settings.EdgeAgentCheckinInterval)
	settings.KubeconfigExpiry = *cmp.Or(payload.KubeconfigExpiry, &settings.KubeconfigExpiry)

	if payload.UserSessionTimeout != nil {
		settings.UserSessionTimeout = *payload.UserSessionTimeout

		userSessionDuration, _ := time.ParseDuration(*payload.UserSessionTimeout)

		handler.JWTService.SetUserSessionDuration(userSessionDuration)
	}

	// With OAuth active and password login refused, the initial administrator is the way back in when a
	// provider breaks. Refuse to save that combination once that account is gone.
	if settings.AuthenticationMethod == portainer.AuthenticationOAuth &&
		oauth.EffectiveInternalAuthPolicy(settings.InternalAuthPolicy) == portainer.InternalAuthPolicyNobody &&
		(payload.AuthenticationMethod != nil || payload.InternalAuthPolicy != nil) {
		if exists, err := tx.User().Exists(1); err != nil {
			return nil, httperror.InternalServerError("Unable to verify the initial administrator account", err)
		} else if !exists {
			return nil, httperror.BadRequest("Invalid internal authentication policy", errors.New("the initial administrator account no longer exists: with OAuth active, let at least administrators sign in with a password, or nobody could recover from a provider failure"))
		}
	}

	if err := handler.updateTLS(settings); err != nil {
		return nil, err
	}

	settings.KubectlShellImage = *cmp.Or(payload.KubectlShellImage, &settings.KubectlShellImage)

	if err := tx.Settings().UpdateSettings(settings); err != nil {
		return nil, httperror.InternalServerError("Unable to persist settings changes inside the database", err)
	}

	return settings, nil
}

func (handler *Handler) updateSnapshotInterval(settings *portainer.Settings, snapshotInterval string) error {
	settings.SnapshotInterval = snapshotInterval

	return handler.SnapshotService.SetSnapshotInterval(snapshotInterval)
}

func (handler *Handler) updateTLS(settings *portainer.Settings) error {
	if (settings.LDAPSettings.TLSConfig.TLS || settings.LDAPSettings.StartTLS) && !settings.LDAPSettings.TLSConfig.TLSSkipVerify {
		caCertPath, _ := handler.FileService.GetPathForTLSFile(filesystem.LDAPStorePath, portainer.TLSFileCA)
		settings.LDAPSettings.TLSConfig.TLSCACertPath = caCertPath

		return nil
	}

	settings.LDAPSettings.TLSConfig.TLSCACertPath = ""

	if err := handler.FileService.DeleteTLSFiles(filesystem.LDAPStorePath); err != nil {
		return httperror.InternalServerError("Unable to remove TLS files from disk", err)
	}

	return nil
}
