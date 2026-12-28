package backup

import (
	"bytes"
	"errors"
	"io"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	operations "github.com/portainer/portainer/api/backup"
	"github.com/portainer/portainer/api/backup/s3"
	"github.com/portainer/portainer/api/crypto"
	"github.com/portainer/portainer/api/http/security/setuptoken"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/request"
)

type restorePayload struct {
	FileContent []byte
	FileName    string
	Password    string
}

// @id Restore
// @summary Triggers a system restore using provided backup file
// @description Triggers a system restore using provided backup file
// @description **Access policy**: public (requires the X-Setup-Token header on an uninitialized instance unless --no-setup-token is set)
// @tags backup
// @accept json
// @param X-Setup-Token header string false "Setup token (required when instance is uninitialized and --no-setup-token is not set)"
// @param restorePayload body restorePayload true "Restore request payload"
// @success 200 "Success"
// @failure 400 "Invalid request"
// @failure 403 "Access denied - invalid or missing setup token"
// @failure 500 "Server error"
// @router /restore [post]
func (h *Handler) restore(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	if err := h.checkRestoreAccess(r); err != nil {
		return err
	}

	var payload restorePayload
	if err := decodeForm(r, &payload); err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	return h.restoreArchive(bytes.NewReader(payload.FileContent), payload.Password)
}

type s3RestorePayload struct {
	// Access key ID
	AccessKeyID string `json:"accessKeyID" example:"AKIAIOSFODNN7EXAMPLE"`
	// Secret access key
	SecretAccessKey string `json:"secretAccessKey"`
	// Region, us-east-1 if it is empty
	Region string `json:"region" example:"us-east-1"`
	// Bucket name
	BucketName string `json:"bucketName" example:"backups"`
	// Address of a compatible service. Empty for AWS S3
	S3CompatibleHost string `json:"s3CompatibleHost" example:"https://s3.example.com"`
	// Name of the backup in the bucket, with its folder
	Filename string `json:"filename" example:"portainer/portainer-backup_299ab403_20240131T020000Z.tar.gz.encrypted"`
	// Password of the backup. Empty if it is not encrypted
	Password string `json:"password"`
}

// Validate leaves the checks to the s3 package.
func (p *s3RestorePayload) Validate(_ *http.Request) error {
	return nil
}

// @id BackupS3Restore
// @summary Restore a backup from S3
// @description Download a backup from AWS S3 or a compatible service, and restore it. Only possible before the instance is initialized.
// @description **Access policy**: public (requires the X-Setup-Token header, not available if --no-setup-token is set)
// @tags backup
// @accept json
// @param X-Setup-Token header string true "Setup token"
// @param body body s3RestorePayload true "Location and password of the backup"
// @success 200 "Success"
// @failure 400 "Invalid request"
// @failure 403 "Access denied - invalid or missing setup token"
// @failure 500 "Server error"
// @router /backup/s3/restore [post]
func (h *Handler) s3Restore(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	// The server connects to an address that the caller chooses, which must not be
	// open to everybody who reaches a new instance.
	if h.SetupToken == "" {
		return httperror.Forbidden("Restoring from S3 is not available without a setup token", errors.New("no setup token is in use"))
	}

	if err := h.checkRestoreAccess(r); err != nil {
		return err
	}

	payload, err := request.GetPayload[s3RestorePayload](r)
	if err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	file, remove, err := s3.Download(r.Context(), portainer.S3BackupSettings{
		AccessKeyID:      payload.AccessKeyID,
		SecretAccessKey:  payload.SecretAccessKey,
		Region:           payload.Region,
		BucketName:       payload.BucketName,
		S3CompatibleHost: payload.S3CompatibleHost,
	}, payload.Filename, h.filestorePath)
	if err != nil {
		return s3Error("Unable to retrieve the backup from S3", err)
	}
	defer remove()

	// The download takes time, in which an administrator may have been created
	if err := h.checkRestoreAccess(r); err != nil {
		return err
	}

	return h.restoreArchive(file, payload.Password)
}

// checkRestoreAccess refuses a request without the setup token, and any request once
// the instance is initialized.
func (h *Handler) checkRestoreAccess(r *http.Request) *httperror.HandlerError {
	if err := setuptoken.Validate(r, h.SetupToken); err != nil {
		return err
	}

	initialized, err := h.adminMonitor.WasInitialized()
	if err != nil {
		return httperror.InternalServerError("Failed to check system initialization", err)
	}
	if initialized {
		return httperror.BadRequest("Cannot restore already initialized instance", errors.New("system already initialized"))
	}

	return nil
}

func (h *Handler) restoreArchive(archive io.Reader, password string) *httperror.HandlerError {
	if err := operations.RestoreArchive(archive, password, h.filestorePath, h.gate, h.dataStore, h.shutdownTrigger); err != nil {
		return restoreError(err)
	}

	// Only stopped now: a rejected or failed restore must not lift the time limit
	// for initializing the instance.
	h.adminMonitor.Stop()

	return nil
}

// restoreError maps a restore failure to the right status code. A backup that does
// this server cannot use is a bad request, not a server error.
func restoreError(err error) *httperror.HandlerError {
	switch {
	case errors.Is(err, operations.ErrPasswordRequiredInFIPSMode),
		errors.Is(err, operations.ErrDatabaseMissing),
		errors.Is(err, operations.ErrDatabaseInvalid),
		errors.Is(err, operations.ErrEncryptionKeyMissing),
		errors.Is(err, crypto.ErrNonFIPSEncryptedFileInFIPSMode),
		errors.Is(err, crypto.ErrFIPSEncryptedFileInNonFIPSMode),
		errors.Is(err, crypto.ErrNonFIPSApprovedEncryptionInFIPSMode):
		return httperror.BadRequest("Cannot restore this backup", err)
	}

	return httperror.InternalServerError("Failed to restore the backup", err)
}

func decodeForm(r *http.Request, p *restorePayload) error {
	content, name, err := request.RetrieveMultiPartFormFile(r, "file")
	if err != nil {
		return err
	}
	p.FileContent = content
	p.FileName = name

	password, _ := request.RetrieveMultiPartFormValue(r, "password", true)
	p.Password = password
	return nil
}
