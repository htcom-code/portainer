package mcp

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/mcpoauth"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
)

// callInfo is what a tool call needs to know about the MCP request it serves.
type callInfo struct {
	credential inprocess.Credential
	// user identifies the Portainer user behind the credential. Limits are
	// counted per user, not per credential: a user can create API keys.
	user       string
	remoteAddr string
	host       string
	// settings are the MCP settings in effect for the request.
	settings portainer.MCPSettings
}

type (
	callContextKey     struct{}
	settingsContextKey struct{}
	oauthContextKey    struct{}
)

// credentialFromRequest returns the credential that the endpoint accepts and
// that tool calls forward to the API: an API key, or an access token of the
// OAuth authorization server of this endpoint (api/mcpoauth). The bouncer
// accepts such a token on the request to this endpoint and on the calls made
// in-process with it, and nowhere else.
//
// The session cookie is deliberately not a credential here: the endpoint is
// meant for MCP clients, and a cookie would make it reachable from any page
// the browser considers same-site. A session JWT as bearer token is not one
// either.
func credentialFromRequest(r *http.Request) (inprocess.Credential, bool) {
	if credential := inprocess.APIKeyCredential(r.Header.Get(portainer.APIKeyHeader)); !credential.IsZero() {
		return credential, true
	}

	if token, ok := bearerToken(r); ok && mcpoauth.IsToken(token) {
		return inprocess.BearerCredential(token), true
	}

	return inprocess.Credential{}, false
}

func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}

	token = strings.TrimSpace(token)

	return token, token != ""
}

// challengeWriter adds the WWW-Authenticate challenge to a 401 answer. MCP
// clients start their OAuth sign-in from it: it names the document that
// leads to the authorization server (RFC 9728). It is only sent while OAuth
// sign-in is enabled, so that nothing changes for an instance that does not
// use it.
type challengeWriter struct {
	http.ResponseWriter
	challenge string
}

func (w *challengeWriter) WriteHeader(status int) {
	if status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
		w.Header().Set("WWW-Authenticate", w.challenge)
	}

	w.ResponseWriter.WriteHeader(status)
}

func (w *challengeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Flush keeps streamed answers working for code that asks the writer itself
// whether it can flush.
func (w *challengeWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// offerOAuth marks the request as addressed to the MCP endpoint, which is
// what lets the bouncer accept an OAuth access token on it, and announces
// the authorization server on answers that refuse the credential. A token
// that is presented and refused is reported as invalid_token, which tells a
// client to refresh it; no token at all is not an error (RFC 6750 section 3).
func offerOAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if oauth := oauthFromContext(r.Context()); oauth.Enabled {
			errorCode := ""
			if _, presented := bearerToken(r); presented {
				errorCode = "invalid_token"
			}

			w = &challengeWriter{ResponseWriter: w, challenge: oauth.Challenge(errorCode)}
		}

		next.ServeHTTP(w, security.ForMCPEndpoint(r))
	})
}

func oauthFromContext(ctx context.Context) mcpoauth.Config {
	oauth, _ := ctx.Value(oauthContextKey{}).(mcpoauth.Config)

	return oauth
}

// requireCredential rejects requests without an accepted credential before
// they reach the bouncer, which would otherwise fall back to the session
// cookie. The bouncer then validates the credential itself.
func requireCredential(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := credentialFromRequest(r); !ok {
			httperror.WriteError(w, http.StatusUnauthorized, "A valid API key or access token is missing", errMissingCredential)

			return
		}

		next.ServeHTTP(w, r)
	})
}

// withCaller records the authenticated caller for the tool handlers.
func withCaller(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		credential, _ := credentialFromRequest(r)

		// The bouncer has authenticated the request by now.
		user := credential.Fingerprint()
		if tokenData, err := security.RetrieveTokenData(r); err == nil && tokenData != nil {
			user = "user:" + strconv.Itoa(int(tokenData.ID))
		}

		// A read-only API key is served as if writes were not allowed,
		// whatever the setting: it gets the read-only tool set, and the
		// proxies accept GET only. The bouncer holds every API call the tools
		// make to the same rule.
		settings := settingsFromContext(r.Context())
		if scoped, err := security.RetrieveScopedTokenData(r); err == nil && scoped != nil && scoped.ReadOnly {
			settings.AllowWrites = false
		}

		ctx := context.WithValue(r.Context(), settingsContextKey{}, settings)

		ctx = context.WithValue(ctx, callContextKey{}, callInfo{
			credential: credential,
			user:       user,
			remoteAddr: r.RemoteAddr,
			host:       r.Host,
			settings:   settings,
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
