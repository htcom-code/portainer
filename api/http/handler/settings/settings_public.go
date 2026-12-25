package settings

import (
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/mcpoauth"
	"github.com/portainer/portainer/api/oauth"
	"github.com/portainer/portainer/api/publicurl"
	"github.com/portainer/portainer/pkg/featureflags"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/response"
)

type publicSettingsResponse struct {
	// Whether an MCP client can connect to the MCP endpoint by signing the user in with OAuth, without an access token
	MCPOAuthEnabled bool `json:"MCPOAuthEnabled" example:"false"`
	// URL to a logo that will be displayed on the login page as well as on top of the sidebar. Will use default Portainer logo when value is empty string
	LogoURL string `json:"LogoURL" example:"https://mycompany.mydomain.tld/logo.png"`
	// Active authentication method for the Portainer instance. Valid values are: 1 for internal, 2 for LDAP, or 3 for oauth
	AuthenticationMethod portainer.AuthenticationMethod `json:"AuthenticationMethod" example:"1"`
	// The minimum required length for a password of any user when using internal auth mode
	RequiredPasswordLength int `json:"RequiredPasswordLength" example:"1"`
	// Deployment options for encouraging deployment as code
	GlobalDeploymentOptions portainer.GlobalDeploymentOptions `json:"GlobalDeploymentOptions"`
	// Whether edge compute features are enabled
	EnableEdgeComputeFeatures bool `json:"EnableEdgeComputeFeatures" example:"true"`
	// Supported feature flags
	Features map[featureflags.Feature]bool `json:"Features"`
	// The URL used for oauth login
	OAuthLoginURI string `json:"OAuthLoginURI" example:"https://gitlab.com/oauth"`
	// The URL used for oauth logout
	OAuthLogoutURI string `json:"OAuthLogoutURI" example:"https://gitlab.com/oauth/logout"`
	// The OAuth providers to offer on the login screen
	OAuthProviders []publicOAuthProvider `json:"OAuthProviders"`
	// Who may sign in with a username and password when OAuth is active: everyone, admins or nobody
	InternalAuthPolicy portainer.InternalAuthPolicy `json:"InternalAuthPolicy" example:"nobody"`
	// The expiry of a Kubeconfig
	KubeconfigExpiry string `example:"24h" default:"0"`
	// Whether team sync is enabled
	TeamSync bool `json:"TeamSync" example:"true"`

	Edge struct {
		// The ping interval for edge agent - used in edge async mode [seconds]
		PingInterval int `json:"PingInterval" example:"60"`
		// The snapshot interval for edge agent - used in edge async mode [seconds]
		SnapshotInterval int `json:"SnapshotInterval" example:"60"`
		// The command list interval for edge agent - used in edge async mode [seconds]
		CommandInterval int `json:"CommandInterval" example:"60"`
		// The check in interval for edge agent (in seconds) - used in non async mode [seconds]
		CheckinInterval int `example:"60"`
	}

	IsDockerDesktopExtension bool `json:"IsDockerDesktopExtension" example:"false"`
	// Whether the setup wizard must send the X-Setup-Token header for admin init / restore
	RequiresSetupToken bool `json:"RequiresSetupToken" example:"false"`
}

// publicOAuthProvider is what the login screen needs to know about a provider, and nothing else
type publicOAuthProvider struct {
	ID   string                      `json:"ID" example:"google-3f9a1c"`
	Name string                      `json:"Name" example:"Google"`
	Kind portainer.OAuthProviderKind `json:"Kind" example:"google"`
	// Path, relative to the application root, that starts the login (the server redirects to the provider)
	LoginURL string `json:"LoginURL" example:"api/auth/oauth/google-3f9a1c/login"`
	// Where to send the browser after a logout of a session opened with this provider
	LogoutURI string `json:"LogoutURI"`
	// The login screen goes to this provider at once, unless it was told not to
	AutoLogin bool `json:"AutoLogin"`
	// The address the provider sends the browser back to. A login only completes at that address: the
	// login screen compares it with its own
	RedirectURI string `json:"RedirectURI"`
}

// @id SettingsPublic
// @summary Retrieve Portainer public settings
// @description Retrieve public settings. Returns a small set of settings that are not reserved to administrators only.
// @description **Access policy**: public
// @tags settings
// @produce json
// @success 200 {object} publicSettingsResponse "Success"
// @failure 500 "Server error"
// @router /settings/public [get]
func (handler *Handler) settingsPublic(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	settings, err := handler.DataStore.Settings().Settings()
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve the settings from the database", err)
	}

	// The logout return address is the public URL only for a browser that came through it; a browser at
	// Portainer's own address is not sent to the gateway after its logout
	settings.PublicURL = publicurl.ForRequest(settings.PublicURL, r, handler.TrustedProxies)

	publicSettings := generatePublicSettings(settings)
	publicSettings.RequiresSetupToken = handler.SetupTokenRequired

	return response.JSON(w, publicSettings)
}

func generatePublicSettings(appSettings *portainer.Settings) *publicSettingsResponse {
	publicSettings := &publicSettingsResponse{
		LogoURL:                   appSettings.LogoURL,
		AuthenticationMethod:      appSettings.AuthenticationMethod,
		RequiredPasswordLength:    appSettings.InternalAuthSettings.RequiredPasswordLength,
		EnableEdgeComputeFeatures: appSettings.EnableEdgeComputeFeatures,
		GlobalDeploymentOptions:   appSettings.GlobalDeploymentOptions,
		KubeconfigExpiry:          appSettings.KubeconfigExpiry,
		Features:                  featureflags.FeatureFlags(),
	}

	publicSettings.Edge.PingInterval = appSettings.Edge.PingInterval
	publicSettings.Edge.SnapshotInterval = appSettings.Edge.SnapshotInterval
	publicSettings.Edge.CommandInterval = appSettings.Edge.CommandInterval
	publicSettings.Edge.CheckinInterval = appSettings.EdgeAgentCheckinInterval

	publicSettings.IsDockerDesktopExtension = appSettings.IsDockerDesktopExtension

	// Not a secret: a client learns the same from the 401 of the MCP endpoint.
	publicSettings.MCPOAuthEnabled = mcpoauth.ConfigFromSettings(appSettings).Enabled

	publicSettings.OAuthProviders = []publicOAuthProvider{}
	publicSettings.InternalAuthPolicy = oauth.EffectiveInternalAuthPolicy(appSettings.InternalAuthPolicy)

	// If OAuth authentication is on, compose the related fields from application settings
	if publicSettings.AuthenticationMethod == portainer.AuthenticationOAuth {
		for _, provider := range appSettings.OAuthProviders {
			publicSettings.OAuthProviders = append(publicSettings.OAuthProviders, publicOAuthProvider{
				ID:          provider.ID,
				Name:        provider.Name,
				Kind:        provider.Kind,
				LoginURL:    oauth.LoginPath(provider.ID),
				LogoutURI:   oauth.LogoutURL(&provider, appSettings.PublicURL),
				AutoLogin:   provider.AutoLogin,
				RedirectURI: provider.RedirectURI,
			})
		}

		// Older clients: the login of the first provider. The authorization request itself is no longer
		// composed here, it needs a state, a PKCE challenge and a nonce issued for one login
		if len(publicSettings.OAuthProviders) > 0 {
			publicSettings.OAuthLoginURI = publicSettings.OAuthProviders[0].LoginURL
			publicSettings.OAuthLogoutURI = publicSettings.OAuthProviders[0].LogoutURI
		}
	}
	// If LDAP authentication is on, compose the related fields from application settings
	if publicSettings.AuthenticationMethod == portainer.AuthenticationLDAP && appSettings.LDAPSettings.GroupSearchSettings != nil {
		if len(appSettings.LDAPSettings.GroupSearchSettings) > 0 {
			publicSettings.TeamSync = len(appSettings.LDAPSettings.GroupSearchSettings[0].GroupBaseDN) > 0
		}
	}

	return publicSettings
}
