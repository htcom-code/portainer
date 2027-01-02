package security

import (
	"context"
	"errors"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/inprocess"
)

// MCPTokenVerifier tells whether a credential claims to be a token issued
// by the MCP OAuth authorization server, and validates an access token.
type MCPTokenVerifier interface {
	// IsToken reports whether a credential has the form of such a token,
	// valid or not, access or refresh.
	IsToken(credential string) bool
	// Verify returns who a valid access token stands for.
	Verify(accessToken string) (*portainer.ScopedTokenData, error)
}

// ErrMCPTokenNotAccepted is returned for an MCP OAuth token presented
// anywhere else than at the MCP endpoint.
var ErrMCPTokenNotAccepted = errors.New("an MCP access token is only accepted by the MCP endpoint")

type mcpEndpointContextKey struct{}

// ForMCPEndpoint marks a request as addressed to the MCP endpoint. The MCP
// handler marks its requests before they reach the bouncer; the mark lives
// in the request context and cannot be set from outside the process.
func ForMCPEndpoint(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), mcpEndpointContextKey{}, true))
}

func isForMCPEndpoint(r *http.Request) bool {
	marked, _ := r.Context().Value(mcpEndpointContextKey{}).(bool)

	return marked
}

// SetMCPTokenVerifier makes the bouncer accept the access tokens of the MCP
// OAuth authorization server. Without a verifier they are refused.
func (bouncer *RequestBouncer) SetMCPTokenVerifier(verifier MCPTokenVerifier) {
	bouncer.mcpTokens = verifier
}

// mcpTokenLookup authenticates a request that carries an MCP OAuth access
// token.
//
// Such a token stands for a user, but only towards the MCP endpoint: it is
// accepted on the request to that endpoint and on the API calls the endpoint
// makes in-process on behalf of its caller, where the restrictions of the
// endpoint apply. Presented to the API directly it is refused, so that a
// client that was given access to the MCP endpoint has not been given the
// REST API with it.
func (bouncer *RequestBouncer) mcpTokenLookup(r *http.Request) (*portainer.ScopedTokenData, error) {
	if bouncer.mcpTokens == nil {
		return nil, nil
	}

	// Only the Authorization header is looked at. As an API key or in the
	// session cookie such a token is not a credential of that kind, and the
	// lookups for those refuse or skip it as they do any unknown value.
	token, ok := extractBearerToken(r)
	if !ok || !bouncer.mcpTokens.IsToken(token) {
		return nil, nil
	}

	if !isForMCPEndpoint(r) && !inprocess.IsInProcess(r) {
		return nil, ErrMCPTokenNotAccepted
	}

	return bouncer.mcpTokens.Verify(token)
}

// readOnlyRefusal tells the holder of a read-only credential why a change is
// refused, and with that what to do about it: another key, or connecting the
// application again.
func readOnlyRefusal(token *portainer.ScopedTokenData) string {
	if token.APIKeyID != 0 {
		return "This API key is read-only"
	}

	return "This application was connected without permission to make changes"
}
