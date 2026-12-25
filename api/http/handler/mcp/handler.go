// Package mcp serves a Model Context Protocol endpoint from the Portainer
// server. Its tools execute existing API operations in-process on behalf of
// the caller, so the caller's own permissions apply to every tool call.
package mcp

import (
	"errors"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/csrf"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/http/security"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"

	"github.com/gorilla/mux"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog/log"
)

const serverName = "portainer"

var (
	errDisabled          = errors.New("the MCP endpoint is disabled in the settings")
	errMissingCredential = errors.New("an API key is required")
)

// Handler is the HTTP handler used to serve the MCP endpoint.
type Handler struct {
	*mux.Router
	dataStore      dataservices.DataStore
	dispatcher     *inprocess.Dispatcher
	trustedOrigins csrf.TrustedOrigins
}

// NewHandler creates a handler that serves the given tools at /mcp. The
// dispatcher executes the tools' API operations; it may still be unbound here
// and must be bound before the first tool call.
func NewHandler(bouncer security.BouncerService, dataStore dataservices.DataStore, dispatcher *inprocess.Dispatcher, trustedOrigins []string, tools ...Tool) *Handler {
	h := &Handler{
		Router:         mux.NewRouter(),
		dataStore:      dataStore,
		dispatcher:     dispatcher,
		trustedOrigins: csrf.NewTrustedOrigins(trustedOrigins),
	}

	server := mcpsdk.NewServer(
		&mcpsdk.Implementation{Name: serverName, Version: portainer.APIVersion},
		&mcpsdk.ServerOptions{
			// The tool set is fixed for the lifetime of the process and the
			// endpoint is stateless: advertise tools only, without change
			// notifications or the deprecated logging capability.
			Capabilities: &mcpsdk.ServerCapabilities{Tools: &mcpsdk.ToolCapabilities{}},
		},
	)

	for _, tool := range tools {
		h.addTool(server, tool)
	}

	// Stateless JSON responses: each POST is answered in full, no session is
	// kept and no stream stays open. The SDK serves both the initialize-based
	// revisions and the per-request revision (2026-07-28) from this handler.
	streamable := mcpsdk.NewStreamableHTTPHandler(
		func(*http.Request) *mcpsdk.Server { return server },
		&mcpsdk.StreamableHTTPOptions{
			Stateless:                    true,
			JSONResponse:                 true,
			PropagateRequestCancellation: true,
			// The SDK's DNS rebinding guard rejects every request that
			// arrives on a loopback address with another Host header, which
			// is what a reverse proxy on the same machine sends. Origin is
			// validated below instead, and the endpoint does not accept the
			// session cookie, so a rebound browser page has no credential.
			DisableLocalhostProtection: true,
		},
	)

	endpoint := bouncer.AuthenticatedAccess(withCaller(streamable))
	endpoint = requireCredential(endpoint)
	endpoint = h.requireTrustedOrigin(endpoint)
	endpoint = h.requireEnabled(endpoint)

	h.Handle("/mcp", endpoint)

	return h
}

// requireEnabled hides the endpoint unless it is enabled in the settings.
func (h *Handler) requireEnabled(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var settings *portainer.Settings

		err := h.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
			var err error
			settings, err = tx.Settings().Settings()

			return err
		})
		if err != nil {
			httperror.WriteError(w, http.StatusInternalServerError, "Unable to retrieve the settings from the database", err)

			return
		}

		if !settings.EnableMCPServer {
			httperror.WriteError(w, http.StatusNotFound, "Not found", errDisabled)

			return
		}

		next.ServeHTTP(w, r)
	})
}

// requireTrustedOrigin refuses browser requests from another origin, on every
// method. The MCP specification requires it of the server and the SDK leaves
// it to the application.
func (h *Handler) requireTrustedOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h.trustedOrigins.CheckOrigin(r); err != nil {
			log.Warn().Err(err).
				Str("host", r.Host).
				Str("origin", r.Header.Get("Origin")).
				Msg("MCP request refused, set " + portainer.TrustedOriginsEnvVar + " to allow this origin")

			httperror.WriteError(w, http.StatusForbidden, "Origin not allowed", err)

			return
		}

		next.ServeHTTP(w, r)
	})
}
