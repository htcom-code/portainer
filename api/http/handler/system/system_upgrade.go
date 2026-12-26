package system

import (
	"errors"
	"net/http"

	httperror "github.com/portainer/portainer/pkg/libhttp/error"
)

var errUpgradeNotOffered = errors.New("the upgrade to Business Edition is not offered by this fork")

// systemUpgrade refuses: upstream replaces the running container with the official Business Edition
// image here, which would remove the fork. The annotations below are upstream's, so that the generated
// API description and client stay the same.
//
// @id systemUpgrade
// @summary Upgrade Portainer to BE
// @description Upgrade Portainer to BE
// @description **Access policy**: administrator
// @tags system
// @produce json
// @success 204 {object} status "Success"
// @router /system/upgrade [post]
func (handler *Handler) systemUpgrade(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	return httperror.Forbidden("This is a fork of Portainer CE. Upgrading it to Business Edition would replace it with an official image, so it is not offered here.", errUpgradeNotOffered)
}
