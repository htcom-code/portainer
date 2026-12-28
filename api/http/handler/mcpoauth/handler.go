// Package mcpoauth serves the OAuth authorization server of the MCP
// endpoint: the discovery documents and the authorization, token and
// revocation endpoints that MCP clients talk to, and the routes the
// application itself uses for the consent page and the lists of connected
// applications.
package mcpoauth

import (
	"errors"
	"net/http"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/http/ratelimit"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/mcpoauth"
	"github.com/portainer/portainer/api/publicurl"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"

	"github.com/gorilla/mux"
)

const (
	issuerPath   = "/api/oauth"
	resourcePath = "/api/mcp"

	wellKnownServer   = "/.well-known/oauth-authorization-server"
	wellKnownOpenID   = "/.well-known/openid-configuration"
	wellKnownResource = "/.well-known/oauth-protected-resource"
)

var (
	errInProcess = errors.New("not available to in-process requests")
	errNoSession = errors.New("a user session is required")
	errAdminOnly = errors.New("administrators only")
)

// Handler is the HTTP handler of the MCP OAuth authorization server.
type Handler struct {
	*mux.Router
	service *mcpoauth.Service
	bouncer security.BouncerService
}

// NewHandler creates the handler. The limits bound what one address can ask
// of the endpoints that need no session.
func NewHandler(bouncer security.BouncerService, service *mcpoauth.Service, limits Limits) *Handler {
	h := &Handler{
		Router:  mux.NewRouter(),
		service: service,
		bouncer: bouncer,
	}

	limits = limits.withDefaults()
	general := ratelimit.New(limits.PerSecond, limits.Burst, limits.TrustedProxies)
	tokens := ratelimit.New(limits.TokenPerSecond, limits.TokenBurst, limits.TrustedProxies)

	// Discovery and authorization share a budget per client address.
	public := func(handler http.HandlerFunc) http.Handler {
		return limitRate(general, bouncer.PublicAccess(handler))
	}

	// The token and revocation endpoints have a budget of their own: what a
	// client needs to keep working, its refresh, must not be stopped by
	// someone who floods the other endpoints from the same address.
	token := func(handler http.HandlerFunc) http.Handler {
		return limitRate(tokens, bouncer.PublicAccess(handler))
	}

	// The consent page and the lists belong to the signed-in user in the
	// browser. A caller of the MCP endpoint must not reach them: it could
	// approve its own request or remove the traces of a grant.
	session := func(handler httperror.LoggerHandler) http.Handler {
		return bouncer.AuthenticatedAccess(refuseInProcess(handler))
	}

	// Discovery. The documents are public and read by clients in browsers
	// as well, hence the open CORS policy on them and on nothing else.
	h.Handle(issuerPath+wellKnownOpenID, public(h.serverMetadata)).Methods(http.MethodGet, http.MethodOptions)
	h.Handle(issuerPath+wellKnownServer, public(h.serverMetadata)).Methods(http.MethodGet, http.MethodOptions)
	h.Handle(resourcePath+wellKnownResource, public(h.resourceMetadata)).Methods(http.MethodGet, http.MethodOptions)

	for _, name := range []string{wellKnownServer, wellKnownOpenID, wellKnownResource} {
		h.PathPrefix(name).Handler(public(h.wellKnown)).Methods(http.MethodGet, http.MethodOptions)
	}

	h.Handle(issuerPath+"/authorize", public(h.authorize)).Methods(http.MethodGet)
	h.Handle(issuerPath+"/token", token(h.token)).Methods(http.MethodPost)
	h.Handle(issuerPath+"/revoke", token(h.revoke)).Methods(http.MethodPost)

	h.Handle(issuerPath+"/consent", session(h.consentInspect)).Methods(http.MethodGet)
	h.Handle(issuerPath+"/consent", session(h.consentDecide)).Methods(http.MethodPost)
	h.Handle(issuerPath+"/grants", session(h.grantList)).Methods(http.MethodGet)
	h.Handle(issuerPath+"/grants/{id}", session(h.grantDelete)).Methods(http.MethodDelete)

	return h
}

// Serves tells whether a request path belongs to this handler.
func Serves(path string) bool {
	return path == issuerPath || strings.HasPrefix(path, issuerPath+"/") ||
		path == resourcePath+wellKnownResource ||
		strings.HasPrefix(path, wellKnownServer) || strings.HasPrefix(path, wellKnownOpenID) || strings.HasPrefix(path, wellKnownResource)
}

func refuseInProcess(next httperror.LoggerHandler) http.Handler {
	return httperror.LoggerHandler(func(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
		if inprocess.IsInProcess(r) {
			return httperror.Forbidden("This operation is not available through the MCP endpoint", errInProcess)
		}

		return next(w, r)
	})
}

// sessionUser returns the user of the browser session a request was made in.
//
// Consent is a person's decision, and the routes that show and record it
// only answer a session: the cookie the browser sends, or a session token. An
// API key is refused. A key is a credential handed to a script, often with
// an expiry and for reading only; if it could approve an authorization
// request, its holder could start one, approve it and keep a grant that
// outlives the key, its expiry and its removal. A request that carries a key
// is refused even when it also carries a session: who decides must not
// depend on which credential the server happens to look at first.
func (h *Handler) sessionUser(r *http.Request) (*portainer.TokenData, *httperror.HandlerError) {
	if len(r.Header.Values(portainer.APIKeyHeader)) > 0 {
		return nil, httperror.Unauthorized("An authorization request is answered in a browser session, not with an API key", errNoSession)
	}

	session, _ := h.bouncer.CookieAuthLookup(r)
	if session == nil {
		session, _ = h.bouncer.JWTAuthLookup(r)
	}

	if session == nil {
		return nil, httperror.Unauthorized("An authorization request is answered in a browser session", errNoSession)
	}

	// The bouncer authenticated the request before; it must have been as
	// the same user.
	authenticated, err := security.RetrieveTokenData(r)
	if err != nil || authenticated == nil || authenticated.ID != session.ID {
		return nil, httperror.Unauthorized("An authorization request is answered in a browser session", errNoSession)
	}

	return session, nil
}

// config returns the configuration when the authorization server is on.
// While it is off every endpoint answers as if it did not exist, like the
// MCP endpoint itself.
func (h *Handler) config(w http.ResponseWriter, r *http.Request) (mcpoauth.Config, bool) {
	cfg, err := h.service.Config()
	if err != nil || !cfg.Enabled {
		http.NotFound(w, r)

		return cfg, false
	}

	return cfg, true
}

// wellKnown serves the discovery documents at the addresses clients derive
// from the issuer and the resource: the well-known name comes first and the
// path of the issuer or resource after it (RFC 8414 section 3.1, RFC 9728
// section 3.1). Behind a gateway that serves Portainer under a sub-path
// those addresses are at the root of the host, outside that sub-path; the
// gateway forwards them either unchanged or with the sub-path removed, and
// both forms are answered.
func (h *Handler) wellKnown(w http.ResponseWriter, r *http.Request) {
	cfg, ok := h.config(w, r)
	if !ok {
		return
	}

	prefix := publicurl.Path(cfg.PublicURL)

	for _, route := range []struct {
		wellKnown string
		path      string
		serve     func(http.ResponseWriter, *http.Request, mcpoauth.Config)
	}{
		{wellKnownServer, issuerPath, serveServerMetadata},
		{wellKnownOpenID, issuerPath, serveServerMetadata},
		{wellKnownResource, resourcePath, serveResourceMetadata},
	} {
		if r.URL.Path == route.wellKnown+route.path || (prefix != "" && r.URL.Path == route.wellKnown+prefix+route.path) {
			route.serve(w, r, cfg)

			return
		}
	}

	http.NotFound(w, r)
}
