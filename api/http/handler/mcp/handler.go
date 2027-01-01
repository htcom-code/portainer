// Package mcp serves a Model Context Protocol endpoint from the Portainer
// server. Its tools execute existing API operations in-process on behalf of
// the caller, so the caller's own permissions apply to every tool call.
package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/csrf"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/mcpoauth"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"

	"github.com/gorilla/mux"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog/log"
)

const serverName = "portainer"

var (
	errDisabled          = errors.New("the MCP endpoint is disabled in the settings")
	errMissingCredential = errors.New("an API key or an access token is required")
)

// Handler is the HTTP handler used to serve the MCP endpoint.
type Handler struct {
	*mux.Router
	dataStore      dataservices.DataStore
	dispatcher     *inprocess.Dispatcher
	trustedOrigins csrf.TrustedOrigins
	gate           *guidanceGate
	limiter        *callLimiter
	// largeShaping is held while a large response is shaped; see shape.
	largeShaping chan struct{}
	tools        []Tool

	// One MCP server per combination of settings that changes the tool set.
	// The settings can change at any time, the tools of a server cannot.
	mu      sync.Mutex
	servers map[string]*mcpsdk.Server
}

// Option configures a Handler.
type Option func(*Handler)

// WithTools serves additional tools next to the generated ones.
func WithTools(tools ...Tool) Option {
	return func(h *Handler) {
		h.tools = append(h.tools, tools...)
	}
}

// NewHandler creates a handler that serves the MCP endpoint at /mcp, with one
// tool per operation of the API specification, generated on first use. The dispatcher executes the
// tools' API operations; it may still be unbound here and must be bound before
// the first tool call.
func NewHandler(bouncer security.BouncerService, dataStore dataservices.DataStore, dispatcher *inprocess.Dispatcher, trustedOrigins []string, opts ...Option) *Handler {
	h := &Handler{
		Router:         mux.NewRouter(),
		dataStore:      dataStore,
		dispatcher:     dispatcher,
		trustedOrigins: csrf.NewTrustedOrigins(trustedOrigins),
		gate:           newGuidanceGate(time.Now),
		limiter:        newCallLimiter(),
		largeShaping:   make(chan struct{}, 1),
		servers:        map[string]*mcpsdk.Server{},
	}

	for _, opt := range opts {
		opt(h)
	}

	// Stateless JSON responses: each POST is answered in full, no session is
	// kept and no stream stays open. The SDK serves both the initialize-based
	// revisions and the per-request revision (2026-07-28) from this handler.
	streamable := mcpsdk.NewStreamableHTTPHandler(
		func(r *http.Request) *mcpsdk.Server { return h.serverFor(settingsFromContext(r.Context())) },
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
			// Only authenticated requests get this far.
			MaxRequestBodyBytes: maxRequestBytes,
		},
	)

	endpoint := bouncer.AuthenticatedAccess(withCaller(streamable))
	endpoint = requireCredential(endpoint)
	endpoint = offerOAuth(endpoint)
	endpoint = h.requireTrustedOrigin(endpoint)
	endpoint = h.requireEnabled(endpoint)

	h.Handle("/mcp", endpoint)

	return h
}

// serverFor returns the MCP server whose tools match the settings.
func (h *Handler) serverFor(settings portainer.MCPSettings) *mcpsdk.Server {
	tags, all := profileTags(settings.Profiles, settings.ExtraTags)
	key := fmt.Sprintf("writes=%t proxy=%t protected=%t all=%t tags=%s", settings.AllowWrites, settings.EnableProxy, settings.ExtraProtection, all, strings.Join(tags, ","))

	h.mu.Lock()
	defer h.mu.Unlock()

	if server, ok := h.servers[key]; ok {
		return server
	}

	server := mcpsdk.NewServer(
		&mcpsdk.Implementation{Name: serverName, Version: portainer.APIVersion},
		&mcpsdk.ServerOptions{
			Instructions: serverInstructions,
			// The tool set of a server never changes and the endpoint is
			// stateless: advertise tools only, without change notifications
			// or the deprecated logging capability.
			Capabilities: &mcpsdk.ServerCapabilities{Tools: &mcpsdk.ToolCapabilities{}},
		},
	)

	// The tools are generated on first use, so that an instance on which the
	// endpoint stays disabled never pays for it, and a specification that
	// cannot be read costs the MCP tools and not the server.
	generated, err := generatedTools(settings.ExtraProtection)
	if err != nil {
		log.Error().Err(err).Msg("unable to generate the MCP tools from the API specification; only the built-in tools are served")
	}

	count := 0

	for _, tool := range slices.Concat(generated, h.tools, proxyToolsIf(settings), []Tool{guidanceTool()}) {
		// Read-only mode serves the GET and HEAD operations only; reads that
		// are shaped as POST are hidden with the writes.
		if (!settings.AllowWrites && !tool.ReadOnly) || !tool.inProfiles(tags, all) {
			continue
		}

		h.addTool(server, tool)
		count++
	}

	log.Debug().Str("settings", key).Int("tools", count).Msg("MCP tool set built")

	h.servers[key] = server

	return server
}

func proxyToolsIf(settings portainer.MCPSettings) []Tool {
	if !settings.EnableProxy {
		return nil
	}

	return proxyTools(!settings.AllowWrites, settings.ExtraProtection)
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

		ctx := context.WithValue(r.Context(), settingsContextKey{}, settings.MCPSettings)
		ctx = context.WithValue(ctx, oauthContextKey{}, mcpoauth.ConfigFromSettings(settings))

		next.ServeHTTP(w, r.WithContext(ctx))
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
