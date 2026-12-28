package s3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	portainer "github.com/portainer/portainer/api"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/rs/zerolog/log"
)

const (
	downloadTimeout = 30 * time.Minute

	// maxDownloadSize keeps a wrong object from filling the disk
	maxDownloadSize = 2 << 30
)

// Download copies an object to a temporary file in dir and returns it, ready to be
// read. The caller has to call remove when it is done.
func Download(ctx context.Context, settings portainer.S3BackupSettings, objectName, dir string) (file *os.File, remove func(), err error) {
	return download(ctx, settings, objectName, dir, maxDownloadSize)
}

func download(ctx context.Context, settings portainer.S3BackupSettings, objectName, dir string, maxSize int64) (file *os.File, remove func(), err error) {
	settings = withSecretsOf(portainer.S3BackupSettings{}, settings)
	if err := validateLocation(&settings); err != nil {
		return nil, nil, err
	}

	if strings.TrimSpace(objectName) == "" {
		return nil, nil, invalid("the name of the backup is required")
	}

	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	object, err := newClient(&settings).GetObject(ctx, &awss3.GetObjectInput{
		Bucket: aws.String(settings.BucketName),
		Key:    aws.String(objectName),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to download the backup: %w", err)
	}
	defer func() { _ = object.Body.Close() }()

	file, err = os.CreateTemp(dir, "s3-restore-*")
	if err != nil {
		return nil, nil, err
	}

	remove = func() {
		if err := errors.Join(file.Close(), os.Remove(file.Name())); err != nil {
			log.Warn().Err(err).Msg("failed to remove a downloaded backup")
		}
	}

	size, err := io.Copy(file, io.LimitReader(object.Body, maxSize+1))
	if err != nil {
		remove()

		return nil, nil, fmt.Errorf("failed to download the backup: %w", err)
	}

	if size > maxSize {
		remove()

		return nil, nil, invalid("the object is larger than %d bytes", maxSize)
	}

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		remove()

		return nil, nil, err
	}

	return file, remove, nil
}
