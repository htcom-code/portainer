package backup

import (
	"errors"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/backup/s3"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/request"
	"github.com/portainer/portainer/pkg/libhttp/response"
)

type s3SettingsPayload struct {
	portainer.S3BackupSettings
}

// Validate leaves the checks to the service, which knows the saved secrets.
func (p *s3SettingsPayload) Validate(_ *http.Request) error {
	return nil
}

type s3SettingsResponse struct {
	portainer.S3BackupSettings
	// Whether a secret access key is saved
	HasSecretAccessKey bool `json:"hasSecretAccessKey" example:"true"`
	// Whether a password is saved
	HasPassword bool `json:"hasPassword" example:"true"`
}

// @id BackupS3SettingsInspect
// @summary Get the settings of the backups to S3
// @description Get the settings of the backups to AWS S3 or a compatible service. The secret access key and the password are always empty.
// @description **Access policy**: administrator
// @tags backup
// @security ApiKeyAuth
// @security jwt
// @produce json
// @success 200 {object} s3SettingsResponse "Success"
// @failure 401 "Unauthorized"
// @failure 500 "Server error"
// @router /backup/s3/settings [get]
func (h *Handler) s3Settings(w http.ResponseWriter, _ *http.Request) *httperror.HandlerError {
	settings, err := h.S3BackupService.Settings()
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve the S3 backup settings", err)
	}

	res := s3SettingsResponse{
		S3BackupSettings:   settings,
		HasSecretAccessKey: settings.SecretAccessKey != "",
		HasPassword:        settings.Password != "",
	}
	res.SecretAccessKey = ""
	res.Password = ""

	return response.JSON(w, res)
}

// @id BackupS3SettingsUpdate
// @summary Update the settings of the backups to S3
// @description Update the settings of the backups to AWS S3 or a compatible service. An empty secret access key or password keeps the saved one.
// @description **Access policy**: administrator
// @tags backup
// @security ApiKeyAuth
// @security jwt
// @accept json
// @param body body portainer.S3BackupSettings true "Settings"
// @success 204 "Success"
// @failure 400 "Invalid request"
// @failure 401 "Unauthorized"
// @failure 500 "Server error"
// @router /backup/s3/settings [post]
func (h *Handler) s3UpdateSettings(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	payload, err := request.GetPayload[s3SettingsPayload](r)
	if err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	if err := h.S3BackupService.UpdateSettings(payload.S3BackupSettings); err != nil {
		return s3Error("Unable to save the S3 backup settings", err)
	}

	return response.Empty(w)
}

// @id BackupS3Execute
// @summary Create a backup in S3
// @description Create a backup with the given settings, which are not saved. An empty secret access key or password stands for the saved one. The response is sent when the backup is stored.
// @description **Access policy**: administrator
// @tags backup
// @security ApiKeyAuth
// @security jwt
// @accept json
// @produce json
// @param body body portainer.S3BackupSettings true "Settings"
// @success 200 {object} portainer.S3BackupStatus "Success"
// @failure 400 "Invalid request"
// @failure 401 "Unauthorized"
// @failure 409 "Another backup is running"
// @failure 500 "Server error"
// @router /backup/s3/execute [post]
func (h *Handler) s3Execute(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	payload, err := request.GetPayload[s3SettingsPayload](r)
	if err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	status, err := h.S3BackupService.Run(payload.S3BackupSettings)
	if err != nil {
		return s3Error("Unable to back up to S3", err)
	}

	return response.JSON(w, status)
}

// @id BackupS3Status
// @summary Get the result of the last backup to S3
// @description Get the result of the last backup to S3, whether it was started by hand or on schedule. The time is empty if there was none.
// @description **Access policy**: administrator
// @tags backup
// @security ApiKeyAuth
// @security jwt
// @produce json
// @success 200 {object} portainer.S3BackupStatus "Success"
// @failure 401 "Unauthorized"
// @failure 500 "Server error"
// @router /backup/s3/status [get]
func (h *Handler) s3Status(w http.ResponseWriter, _ *http.Request) *httperror.HandlerError {
	status, err := h.S3BackupService.Status()
	if err != nil {
		return httperror.InternalServerError("Unable to retrieve the result of the last S3 backup", err)
	}

	return response.JSON(w, status)
}

func s3Error(message string, err error) *httperror.HandlerError {
	if _, ok := errors.AsType[*s3.SettingsError](err); ok {
		return httperror.BadRequest(message, err)
	}

	if errors.Is(err, s3.ErrRunning) {
		return httperror.Conflict(message, err)
	}

	return httperror.InternalServerError(message, err)
}
