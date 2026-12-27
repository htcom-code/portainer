package auth

import (
	"net/http"
	"strconv"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/logoutcontext"
	"github.com/portainer/portainer/pkg/libhttp"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/response"
)

// @id Logout
// @summary Logout
// @description **Access policy**: public
// @security ApiKeyAuth
// @security jwt
// @tags auth
// @success 204 "Success"
// @failure 500 "Server error"
// @router /auth/logout [post]
func (handler *Handler) logout(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	tokenData, _ := handler.bouncer.CookieAuthLookup(r)

	// A browser can hold two session cookies: one from before the session cookie was scoped to the public
	// URL (Path=/) and the current one. Both are expired below; revoke whatever was presented as well.
	for _, cookie := range r.Cookies() {
		if cookie.Name == portainer.AuthCookieKey && cookie.Value != "" {
			handler.bouncer.RevokeJWT(cookie.Value)
		}
	}

	if tokenData != nil {
		handler.KubernetesTokenCacheManager.RemoveUserFromCache(tokenData.ID)
		handler.KubernetesClientFactory.ClearUserClientCache(strconv.Itoa(int(tokenData.ID)))
		logoutcontext.Cancel(tokenData.Token)
		handler.bouncer.RevokeJWT(tokenData.Token)

		handler.AuditService.RecordAuth(audit.AuthLog{
			Type:     audit.Logout,
			UserID:   tokenData.ID,
			Username: tokenData.Username,
			Origin:   libhttp.ClientIP(r, handler.TrustedProxies),
		})
	}

	var settings *portainer.Settings
	if err := handler.DataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		settings, err = tx.Settings().Settings()
		return err
	}); err != nil {
		return httperror.InternalServerError("Unable to retrieve settings from the database", err)
	}

	security.RemoveAuthCookie(w, handler.authCookieScope(r, settings))

	return response.Empty(w)
}
