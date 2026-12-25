package apikey

import (
	"time"

	portainer "github.com/portainer/portainer/api"
)

// Options restrict a new API key. The zero value restricts nothing.
type Options struct {
	// ExpiresAt is the Unix timestamp from which the key is refused; 0 for never.
	ExpiresAt int64
	// ReadOnly limits the key to requests that read.
	ReadOnly bool
}

// IsExpired reports whether the key is past its expiry at the given time.
func IsExpired(apiKey *portainer.APIKey, now time.Time) bool {
	return apiKey.ExpiresAt != 0 && now.Unix() >= apiKey.ExpiresAt
}

// APIKeyService represents a service for managing API keys.
type APIKeyService interface {
	HashRaw(rawKey string) string
	GenerateApiKey(user portainer.User, description string, options ...Options) (string, *portainer.APIKey, error)
	GetAPIKey(apiKeyID portainer.APIKeyID) (*portainer.APIKey, error)
	GetAPIKeys(userID portainer.UserID) ([]portainer.APIKey, error)
	GetDigestUserAndKey(digest string) (portainer.User, portainer.APIKey, error)
	UpdateAPIKey(apiKey *portainer.APIKey) error
	DeleteAPIKey(apiKeyID portainer.APIKeyID) error
	InvalidateUserKeyCache(userId portainer.UserID) bool
}
