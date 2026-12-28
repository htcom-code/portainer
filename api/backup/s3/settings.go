package s3

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/scheduler"
)

const (
	// DefaultRetention is how many backups are kept if the settings do not say it.
	DefaultRetention = 14

	maxRetention = 1000

	// The backup holds all credentials of the instance and is stored elsewhere
	minPasswordLength = 12
)

var (
	bucketPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,254}$`)
	prefixPattern = regexp.MustCompile(`^[A-Za-z0-9!_.*'()/-]{0,512}$`)
)

// SettingsError is returned for settings that cannot be used.
type SettingsError struct {
	message string
}

func (e *SettingsError) Error() string {
	return e.message
}

func invalid(format string, args ...any) error {
	return &SettingsError{message: fmt.Sprintf(format, args...)}
}

// withSecretsOf returns updated with the secrets of current where it has none, and
// with the defaults and spellings that the rest of the package expects.
func withSecretsOf(current, updated portainer.S3BackupSettings) portainer.S3BackupSettings {
	if updated.SecretAccessKey == "" {
		updated.SecretAccessKey = current.SecretAccessKey
	}

	if updated.Password == "" {
		updated.Password = current.Password
	}

	if updated.Retention == 0 {
		updated.Retention = DefaultRetention
	}

	updated.CronRule = strings.TrimSpace(updated.CronRule)
	updated.S3CompatibleHost = strings.TrimRight(strings.TrimSpace(updated.S3CompatibleHost), "/")
	updated.Prefix = strings.Trim(strings.TrimSpace(updated.Prefix), "/")

	return updated
}

func validate(settings *portainer.S3BackupSettings) error {
	if settings.CronRule != "" {
		if err := scheduler.ValidateCronRule(settings.CronRule); err != nil {
			return invalid("invalid cron rule: %s", err)
		}
	}

	if err := validateLocation(settings); err != nil {
		return err
	}

	if len(settings.Password) < minPasswordLength {
		return invalid("a password of at least %d characters is required, as the backup contains all credentials of this instance", minPasswordLength)
	}

	if settings.Retention < 1 || settings.Retention > maxRetention {
		return invalid("the number of backups to keep must be between 1 and %d", maxRetention)
	}

	if !prefixPattern.MatchString(settings.Prefix) || strings.Contains(settings.Prefix, "//") {
		return invalid("invalid prefix")
	}

	return nil
}

// validateLocation checks what is needed to connect to the bucket.
func validateLocation(settings *portainer.S3BackupSettings) error {
	if !bucketPattern.MatchString(settings.BucketName) {
		return invalid("invalid or missing bucket name")
	}

	if settings.AccessKeyID == "" || settings.SecretAccessKey == "" {
		return invalid("the access key ID and the secret access key are required")
	}

	if settings.S3CompatibleHost != "" {
		if err := validateHost(settings.S3CompatibleHost); err != nil {
			return invalid("invalid S3 compatible host: %s", err)
		}
	}

	return nil
}

func validateHost(host string) error {
	u, err := url.Parse(host)
	if err != nil {
		return errors.New("not a URL")
	}

	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return errors.New("it must begin with http:// or https://")
	}

	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("only a scheme, a host and a port are allowed")
	}

	return nil
}
