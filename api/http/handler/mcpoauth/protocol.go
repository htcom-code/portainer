package mcpoauth

import (
	"net/http"

	"github.com/portainer/portainer/api/mcpoauth"

	"github.com/rs/zerolog/log"
	"github.com/segmentio/encoding/json"
)

const maxFormBytes = 16 << 10

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Debug().Err(err).Msg("failed to write an OAuth response")
	}
}

func discoveryHeaders(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, MCP-Protocol-Version")
	w.Header().Set("Cache-Control", "public, max-age=300")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)

		return false
	}

	return true
}

func serveServerMetadata(w http.ResponseWriter, r *http.Request, cfg mcpoauth.Config) {
	if discoveryHeaders(w, r) {
		writeJSON(w, http.StatusOK, cfg.ServerMetadata())
	}
}

func serveResourceMetadata(w http.ResponseWriter, r *http.Request, cfg mcpoauth.Config) {
	if discoveryHeaders(w, r) {
		writeJSON(w, http.StatusOK, cfg.ResourceMetadata())
	}
}

func (h *Handler) serverMetadata(w http.ResponseWriter, r *http.Request) {
	if cfg, ok := h.config(w, r); ok {
		serveServerMetadata(w, r, cfg)
	}
}

func (h *Handler) resourceMetadata(w http.ResponseWriter, r *http.Request) {
	if cfg, ok := h.config(w, r); ok {
		serveResourceMetadata(w, r, cfg)
	}
}

// authorize is where a client sends the user's browser. It needs no session
// and does not look for one: the session cookie is SameSite=Strict and is
// not sent on a navigation that starts at another site, which is how a
// hosted client arrives. The request is validated, sealed and handed to the
// consent page of the application, which signs the user in if needed.
func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	cfg, ok := h.config(w, r)
	if !ok {
		return
	}

	w.Header().Set("Cache-Control", "no-store")

	query := r.URL.Query()

	// A parameter given twice is ambiguous: which one is checked and which
	// one is used must never differ (OAuth 2.1 section 3.1). resource is the
	// exception, RFC 8707 allows several.
	for name, values := range query {
		if name != "resource" && len(values) > 1 {
			http.Error(w, "The authorization request is not valid: a parameter is given more than once.", http.StatusBadRequest)

			return
		}
	}

	consentURL, refusal := h.service.Authorize(r.Context(), cfg, mcpoauth.AuthorizeParams{
		ResponseType:        query.Get("response_type"),
		ClientID:            query.Get("client_id"),
		RedirectURI:         query.Get("redirect_uri"),
		State:               query.Get("state"),
		CodeChallenge:       query.Get("code_challenge"),
		CodeChallengeMethod: query.Get("code_challenge_method"),
		Scope:               query.Get("scope"),
		Resources:           query["resource"],
	})
	if refusal != nil {
		if refusal.Redirect != "" {
			http.Redirect(w, r, refusal.Redirect, http.StatusFound)

			return
		}

		// The client or its redirect URI is not established: the user is
		// told here and sent nowhere. Plain text, and nothing of the request
		// is repeated in it.
		http.Error(w, "The authorization request is not valid. "+refusal.Description, http.StatusBadRequest)

		return
	}

	http.Redirect(w, r, consentURL, http.StatusFound)
}

func tokenHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func parseForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)

	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, mcpoauth.TokenError{Code: "invalid_request", Description: "The request must be a form of at most 16 KiB."})

		return false
	}

	return true
}

// token serves the authorization code and refresh token grants to public
// clients. Everything is read from the request body.
func (h *Handler) token(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.config(w, r); !ok {
		return
	}

	tokenHeaders(w)

	if !parseForm(w, r) {
		return
	}

	form := r.PostForm

	for name, values := range form {
		if name != "resource" && len(values) > 1 {
			writeJSON(w, http.StatusBadRequest, mcpoauth.TokenError{Code: "invalid_request", Description: "A parameter is given more than once."})

			return
		}
	}

	var (
		response *mcpoauth.TokenResponse
		refusal  *mcpoauth.TokenError
	)

	switch form.Get("grant_type") {
	case "authorization_code":
		response, refusal = h.service.ExchangeCode(form.Get("client_id"), form.Get("code"), form.Get("redirect_uri"), form.Get("code_verifier"), form["resource"])
	case "refresh_token":
		response, refusal = h.service.Refresh(form.Get("client_id"), form.Get("refresh_token"), form["resource"])
	default:
		refusal = &mcpoauth.TokenError{Code: "unsupported_grant_type", Description: "Supported grant types: authorization_code, refresh_token."}
	}

	if refusal != nil {
		status := http.StatusBadRequest
		if refusal.Code == "server_error" {
			status = http.StatusInternalServerError
		}

		writeJSON(w, status, refusal)

		return
	}

	writeJSON(w, http.StatusOK, response)
}

// revoke ends the grant of the presented token (RFC 7009). The answer is
// the same whether the token was known or not.
func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.config(w, r); !ok {
		return
	}

	tokenHeaders(w)

	if !parseForm(w, r) {
		return
	}

	h.service.Revoke(r.PostForm.Get("token"))
	w.WriteHeader(http.StatusOK)
}
