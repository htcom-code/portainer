package mcp

import (
	"context"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/inprocess"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
)

// callInfo is what a tool call needs to know about the MCP request it serves.
type callInfo struct {
	credential inprocess.Credential
	remoteAddr string
	host       string
	// settings are the MCP settings in effect for the request.
	settings portainer.MCPSettings
}

type (
	callContextKey     struct{}
	settingsContextKey struct{}
)

// credentialFromRequest returns the credential that the endpoint accepts and
// that tool calls forward to the API. Only API keys are accepted for now.
//
// The session cookie is deliberately not a credential here: the endpoint is
// meant for MCP clients, and a cookie would make it reachable from any page
// the browser considers same-site. Support for bearer tokens belongs here.
func credentialFromRequest(r *http.Request) (inprocess.Credential, bool) {
	credential := inprocess.APIKeyCredential(r.Header.Get(portainer.APIKeyHeader))

	return credential, !credential.IsZero()
}

// requireCredential rejects requests without an accepted credential before
// they reach the bouncer, which would otherwise fall back to the session
// cookie. The bouncer then validates the credential itself.
func requireCredential(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := credentialFromRequest(r); !ok {
			httperror.WriteError(w, http.StatusUnauthorized, "A valid API key is missing", errMissingCredential)

			return
		}

		next.ServeHTTP(w, r)
	})
}

// withCaller records the authenticated caller for the tool handlers.
func withCaller(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		credential, _ := credentialFromRequest(r)

		ctx := context.WithValue(r.Context(), callContextKey{}, callInfo{
			credential: credential,
			remoteAddr: r.RemoteAddr,
			host:       r.Host,
			settings:   settingsFromContext(r.Context()),
		})

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func callFromContext(ctx context.Context) (callInfo, bool) {
	c, ok := ctx.Value(callContextKey{}).(callInfo)

	return c, ok
}

func settingsFromContext(ctx context.Context) portainer.MCPSettings {
	settings, _ := ctx.Value(settingsContextKey{}).(portainer.MCPSettings)

	return settings
}
