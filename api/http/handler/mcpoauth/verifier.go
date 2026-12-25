package mcpoauth

import (
	"errors"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/mcpoauth"
)

// TokenVerifier lets the bouncer accept the access tokens of the
// authorization server at the MCP endpoint.
type TokenVerifier struct {
	Service *mcpoauth.Service
}

// IsToken reports whether a credential has the form of a token of the
// authorization server.
func (v TokenVerifier) IsToken(credential string) bool {
	return mcpoauth.IsToken(credential)
}

// Verify returns the user a valid access token stands for, with the user's
// current role: what the token allows is decided at every request.
func (v TokenVerifier) Verify(accessToken string) (*portainer.ScopedTokenData, error) {
	token, err := v.Service.VerifyAccessToken(accessToken)
	if err != nil {
		return nil, err
	}

	if token.User == nil {
		return nil, errors.New("access token without user")
	}

	return &portainer.ScopedTokenData{
		TokenData: &portainer.TokenData{
			ID:       token.User.ID,
			Username: token.User.Username,
			Role:     token.User.Role,
		},
		Scope: portainer.DefaultTokenScope,
		// Without the user's consent to changes the token is held to reading
		// by the same rule as a read-only API key, on every call it makes.
		ReadOnly: token.ReadOnly,
	}, nil
}
