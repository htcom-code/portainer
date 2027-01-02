package settings

import (
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/security"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/response"
)

type settingsInspectResponse struct {
	*portainer.Settings
	// UndeclaredProxy is true when this request came through a reverse proxy that is not listed in --trusted-proxies: every client behind it has the address of the proxy, and they share the limits that are counted per address
	UndeclaredProxy bool `json:"UndeclaredProxy" example:"false"`
}

// @id SettingsInspect
// @summary Retrieve Portainer settings
// @description Retrieve Portainer settings.
// @description **Access policy**: administrator
// @tags settings
// @security ApiKeyAuth
// @security jwt
// @produce json
// @success 200 {object} settingsInspectResponse "Success"
// @failure 500 "Server error"
// @router /settings [get]
func (handler *Handler) settingsInspect(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	settings, err := handler.DataStore.Settings().Settings()
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve the settings from the database", err)
	}

	hideFields(settings)
	return response.JSON(w, settingsInspectResponse{
		Settings:        settings,
		UndeclaredProxy: security.IsForwardedByUndeclaredProxy(r, handler.TrustedProxies),
	})
}
