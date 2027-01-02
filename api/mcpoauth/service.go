package mcpoauth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"

	"github.com/rs/zerolog/log"
)

const (
	maxStateLen         = 1024
	maxScopeLen         = 512
	maxGrantsPerUser    = 50
	lastUsedGranularity = time.Minute
)

var (
	// ErrDisabled is returned while the authorization server is switched off.
	ErrDisabled = errors.New("OAuth sign-in to the MCP endpoint is not enabled")
	// ErrInvalidToken is returned for an access token that is not accepted.
	ErrInvalidToken = errors.New("invalid access token")
	// ErrGrantNotFound is returned for a grant that does not exist or is not
	// the caller's.
	ErrGrantNotFound = errors.New("connected application not found")
)

// Service is the authorization server.
type Service struct {
	dataStore dataservices.DataStore
	documents *DocumentFetcher
	requests  *requestStore
	codes     *codeStore
	now       func() time.Time

	// afterCodeClaimed is called by tests between the claim of a code and
	// the storage of its grant.
	afterCodeClaimed func()

	// lastUsed serializes the updates of the last-use time, so that a burst
	// of calls with one token writes once.
	lastUsed sync.Mutex
}

// NewService creates the authorization server.
func NewService(dataStore dataservices.DataStore) *Service {
	return newService(dataStore, NewDocumentFetcher(), time.Now)
}

func newService(dataStore dataservices.DataStore, documents *DocumentFetcher, now func() time.Time) *Service {
	documents.now = now

	return &Service{
		dataStore: dataStore,
		documents: documents,
		requests:  newRequestStore(now),
		codes:     newCodeStore(now),
		now:       now,
	}
}

// Config returns the configuration in effect.
func (s *Service) Config() (Config, error) {
	var cfg Config

	err := s.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		cfg, err = configTx(tx)

		return err
	})

	return cfg, err
}

func configTx(tx dataservices.DataStoreTx) (Config, error) {
	settings, err := tx.Settings().Settings()
	if err != nil {
		return Config{}, err
	}

	return ConfigFromSettings(settings), nil
}

// AuthorizeParams are the parameters of an authorization request.
type AuthorizeParams struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Scope               string
	Resources           []string
}

// AuthorizeError is a refused authorization request. When Redirect is set
// the client is told, at its redirect URI; otherwise the client or its
// redirect URI could not be established and the user is told instead:
// sending the user anywhere at that point would make this server an open
// redirector.
type AuthorizeError struct {
	Code        string
	Description string
	// Redirect is the address to send the browser to, error included.
	Redirect string
}

func (e *AuthorizeError) Error() string { return e.Code + ": " + e.Description }

// redirectWith adds parameters to a redirect URI. The issuer is always
// among them (RFC 9207), on errors too: a client that talks to several
// authorization servers uses it to tell whose answer it holds.
func redirectWith(redirectURI, issuer, state string, params map[string]string) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return ""
	}

	query := u.Query()
	for name, value := range params {
		query.Set(name, value)
	}

	if state != "" {
		query.Set("state", state)
	}

	query.Set("iss", issuer)
	u.RawQuery = query.Encode()

	return u.String()
}

// resolveClient finds a client by its ID: among the registered ones first,
// then, for an address, by its metadata document.
func (s *Service) resolveClient(ctx context.Context, cfg Config, clientID string) (*Client, error) {
	if clientID == "" {
		return nil, ErrUnknownClient
	}

	for _, registered := range cfg.Clients {
		if registered.ID == clientID {
			return &Client{ID: registered.ID, Name: registered.Name, RedirectURIs: registered.RedirectURIs, Kind: ClientRegistered}, nil
		}
	}

	if !IsDocumentClientID(clientID) {
		return nil, ErrUnknownClient
	}

	return s.documents.Fetch(ctx, clientID, cfg.DocumentHosts, func() bool { return s.isConnected(cfg, clientID) })
}

// isConnected tells whether any user has a grant for the client that can
// still be used.
func (s *Service) isConnected(cfg Config, clientID string) bool {
	now := s.now()
	connected := false

	err := s.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		grants, err := tx.MCPOAuthGrant().ReadAll(func(grant portainer.MCPOAuthGrant) bool {
			return grant.ClientID == clientID && grant.Resource == cfg.Resource && !grantEnded(&grant, now)
		})
		connected = len(grants) > 0

		return err
	})
	if err != nil {
		log.Warn().Err(err).Msg("failed to read the MCP OAuth grants")
	}

	return connected
}

// Authorize validates an authorization request and returns the address of
// the consent page that continues it. Nothing is stored.
func (s *Service) Authorize(ctx context.Context, cfg Config, params AuthorizeParams) (string, *AuthorizeError) {
	if !cfg.Enabled {
		return "", &AuthorizeError{Code: "temporarily_unavailable", Description: ErrDisabled.Error()}
	}

	client, err := s.resolveClient(ctx, cfg, params.ClientID)
	if err != nil {
		return "", &AuthorizeError{Code: "invalid_client", Description: clientErrorDescription(err)}
	}

	if !client.AllowsRedirect(params.RedirectURI) {
		return "", &AuthorizeError{Code: "invalid_request", Description: "The redirect_uri is not one of this client's redirect URIs."}
	}

	// From here on the client is known and the redirect URI is its own.
	refuse := func(code, description string) (string, *AuthorizeError) {
		state := params.State
		if len(state) > maxStateLen {
			state = ""
		}

		return "", &AuthorizeError{
			Code:        code,
			Description: description,
			Redirect:    redirectWith(params.RedirectURI, cfg.Issuer, state, map[string]string{"error": code, "error_description": description}),
		}
	}

	switch {
	case params.ResponseType != "code":
		return refuse("unsupported_response_type", "Only the response type code is supported.")
	case len(params.State) > maxStateLen:
		return refuse("invalid_request", "The state is too long.")
	case params.CodeChallengeMethod != "S256" || !validCodeChallenge(params.CodeChallenge):
		return refuse("invalid_request", "A PKCE code_challenge with the method S256 is required.")
	case len(params.Scope) > maxScopeLen:
		return refuse("invalid_scope", "The scope is too long.")
	}

	for _, resource := range params.Resources {
		if !sameResource(resource, cfg.Resource) {
			return refuse("invalid_target", "This server issues tokens for "+cfg.Resource+" only.")
		}
	}

	write, ok := parseScope(params.Scope)
	if !ok {
		return refuse("invalid_scope", "Supported scopes: "+ScopeRead+", "+ScopeWrite+".")
	}

	sealed, err := s.requests.seal(PendingRequest{
		ID:            randomString(),
		ClientID:      client.ID,
		ClientName:    client.Name,
		ClientKind:    client.Kind,
		LoopbackOnly:  isLoopbackRedirect(params.RedirectURI),
		RedirectURI:   params.RedirectURI,
		State:         params.State,
		CodeChallenge: params.CodeChallenge,
		Write:         write,
		Resource:      cfg.Resource,
		Epoch:         cfg.Epoch,
		ExpiresAt:     s.now().Add(RequestTTL),
	})
	if err != nil {
		return refuse("server_error", "The request could not be processed.")
	}

	return cfg.ConsentURL(sealed), nil
}

func clientErrorDescription(err error) string {
	switch {
	case errors.Is(err, ErrDocumentHostNotAllowed):
		return "This application identifies itself with a document on a host that the administrator of this Portainer has not allowed."
	case errors.Is(err, ErrTooManyDocumentFetches):
		return ErrTooManyDocumentFetches.Error()
	case errors.Is(err, ErrDocumentUnavailable):
		return "The document that describes this application could not be used: " + strings.TrimPrefix(err.Error(), ErrDocumentUnavailable.Error()+": ")
	default:
		return "This application is not known to this Portainer."
	}
}

// validCodeChallenge checks the form of an S256 challenge: the base64url
// encoding of a SHA-256 digest, without padding.
func validCodeChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}

	raw, err := base64.RawURLEncoding.DecodeString(challenge)

	return err == nil && len(raw) == sha256.Size
}

// parseScope tells whether write access is asked for. An empty scope means
// read access. Unknown scopes are ignored as long as a known one is present.
func parseScope(scope string) (write bool, ok bool) {
	names := strings.Fields(scope)
	if len(names) == 0 {
		return false, true
	}

	known := false

	for _, name := range names {
		switch name {
		case ScopeRead, ScopeOffline:
			known = true
		case ScopeWrite:
			known, write = true, true
		}
	}

	return write, known
}

func grantedScope(write bool) string {
	if write {
		return ScopeRead + " " + ScopeWrite
	}

	return ScopeRead
}

// ConsentView is what the consent page shows about a request.
type ConsentView struct {
	ClientID   string `json:"ClientID"`
	ClientName string `json:"ClientName"`
	// ClientKind is "registered" (by an administrator) or "document" (the
	// client describes itself in a document at the address ClientID).
	ClientKind string `json:"ClientKind"`
	// RedirectHost is where the browser is sent after the decision.
	RedirectHost string `json:"RedirectHost"`
	// LoopbackOnly is true when this request returns to an address on the
	// computer the browser runs on: any program there can present itself as
	// this client.
	LoopbackOnly bool `json:"LoopbackOnly"`
	// WriteRequested is true when the client asked to make changes.
	WriteRequested bool `json:"WriteRequested"`
	// WriteAvailable is true when the MCP settings allow changes.
	WriteAvailable bool `json:"WriteAvailable"`
	// Resource is the MCP endpoint the access is for.
	Resource  string `json:"Resource"`
	ExpiresAt int64  `json:"ExpiresAt"`
}

// OpenRequest returns what the consent page shows, and from then on the
// request belongs to this user.
func (s *Service) OpenRequest(sealed string, userID portainer.UserID) (*ConsentView, error) {
	cfg, err := s.Config()
	if err != nil {
		return nil, err
	}

	if !cfg.Enabled {
		return nil, ErrDisabled
	}

	request, err := s.requests.open(sealed, userID)
	if err != nil {
		return nil, err
	}

	if !cfg.stillValid(request) {
		return nil, ErrInvalidRequest
	}

	return &ConsentView{
		ClientID:       request.ClientID,
		ClientName:     request.ClientName,
		ClientKind:     request.ClientKind,
		RedirectHost:   RedirectHost(request.RedirectURI),
		LoopbackOnly:   request.LoopbackOnly,
		WriteRequested: request.Write,
		WriteAvailable: cfg.AllowWrites,
		Resource:       request.Resource,
		ExpiresAt:      request.ExpiresAt.Unix(),
	}, nil
}

// Decide records the user's decision and returns the address to send the
// browser to: the client's redirect URI with a code, or with the refusal.
// Write access is given only when the client asked for it, the user ticked
// it and the settings allow writes.
func (s *Service) Decide(sealed string, userID portainer.UserID, approve, write bool) (string, error) {
	cfg, err := s.Config()
	if err != nil {
		return "", err
	}

	if !cfg.Enabled {
		return "", ErrDisabled
	}

	request, err := s.requests.decide(sealed, userID)
	if err != nil {
		return "", err
	}

	if !cfg.stillValid(request) {
		return "", ErrInvalidRequest
	}

	if !approve {
		return redirectWith(request.RedirectURI, cfg.Issuer, request.State, map[string]string{
			"error":             "access_denied",
			"error_description": "The user refused the request.",
		}), nil
	}

	code, err := s.codes.issue(request, userID, write && request.Write && cfg.AllowWrites)
	if err != nil {
		return "", err
	}

	return redirectWith(request.RedirectURI, cfg.Issuer, request.State, map[string]string{"code": code}), nil
}

// TokenResponse is a successful answer of the token endpoint.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// TokenError is a refusal of the token endpoint (RFC 6749 section 5.2).
type TokenError struct {
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *TokenError) Error() string { return e.Code + ": " + e.Description }

func invalidGrant(description string) *TokenError {
	return &TokenError{Code: "invalid_grant", Description: description}
}

// ExchangeCode turns an authorization code into tokens. A code works once;
// presenting it again revokes what its first use produced.
func (s *Service) ExchangeCode(clientID, code, redirectURI, verifier string, resources []string) (*TokenResponse, *TokenError) {
	if clientID == "" || code == "" {
		return nil, &TokenError{Code: "invalid_request", Description: "client_id and code are required."}
	}

	now := s.now()
	digest := Digest(code)

	s.codes.mu.Lock()

	issued, ok := s.codes.codes[digest]
	if !ok {
		s.codes.mu.Unlock()

		return nil, invalidGrant("The code is not valid.")
	}

	if issued.request.ClientID != clientID {
		s.codes.mu.Unlock()

		return nil, invalidGrant("The code was issued to another client.")
	}

	if issued.used {
		// The first use may still be running, with no grant stored yet: it
		// is told, and ends its own grant when it gets there.
		issued.reused = true
		grantID := issued.grantID
		s.codes.mu.Unlock()

		// The code leaked or the client is broken; either way the tokens of
		// its first use are not trusted anymore.
		if grantID != 0 {
			if err := s.deleteGrant(grantID); err != nil {
				log.Warn().Err(err).Msg("failed to revoke the grant of a code that was used twice")
			}
		}

		return nil, invalidGrant("The code was used already.")
	}

	if !issued.expiresAt.After(now) {
		s.codes.mu.Unlock()

		return nil, invalidGrant("The code has expired.")
	}

	// Whatever follows, this code is spent: a wrong verifier or redirect URI
	// does not get a second try.
	issued.used = true
	s.codes.mu.Unlock()

	if s.afterCodeClaimed != nil {
		s.afterCodeClaimed()
	}

	if issued.request.RedirectURI != redirectURI {
		return nil, invalidGrant("The redirect_uri is not the one of the authorization request.")
	}

	if !verifyCodeChallenge(issued.request.CodeChallenge, verifier) {
		return nil, invalidGrant("The code_verifier does not match the code_challenge.")
	}

	for _, resource := range resources {
		if !sameResource(resource, issued.request.Resource) {
			return nil, &TokenError{Code: "invalid_target", Description: "The code was issued for " + issued.request.Resource + "."}
		}
	}

	var (
		response *TokenResponse
		refusal  *TokenError
		grantID  portainer.MCPOAuthGrantID
	)

	err := s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		cfg, err := configTx(tx)
		if err != nil {
			return err
		}

		if !cfg.Enabled || !cfg.stillValid(issued.request) {
			refusal = invalidGrant("The code is not valid anymore.")

			return nil
		}

		user, err := tx.User().Read(issued.userID)
		if err != nil {
			refusal = invalidGrant("The code is not valid anymore.")

			return ignoreNotFound(tx, err)
		}

		// A code is approved in a session. When the user's sessions were
		// ended since (a new password, set by the user or an administrator,
		// or a new role), the approval ended with them: a code approved in a
		// stolen session must not become a grant after the owner locked the
		// thief out. Read in this transaction, so the order with a change
		// that happens at the same moment is decided by the database: either
		// the change is seen here, or the grant exists when the change
		// removes the user's grants. Times are whole seconds, and within one
		// second the order cannot be told: then the code is refused.
		if user.TokenIssueAt >= issued.approvedAt.Unix() {
			refusal = invalidGrant("The code is not valid anymore.")

			return nil
		}

		if err := pruneUserGrants(tx, issued.userID, now); err != nil {
			return err
		}

		grant := &portainer.MCPOAuthGrant{
			UserID:      issued.userID,
			ClientID:    issued.request.ClientID,
			ClientName:  issued.request.ClientName,
			RedirectURI: issued.request.RedirectURI,
			Resource:    issued.request.Resource,
			Write:       issued.write,
			CreatedAt:   now.Unix(),
			LastUsedAt:  now.Unix(),
			ExpiresAt:   now.Add(GrantTTL).Unix(),
		}

		// The tokens name the grant, so the grant needs its identifier first.
		if err := tx.MCPOAuthGrant().Create(grant); err != nil {
			return err
		}

		family := randomFamily()
		grant.RefreshFamilyDigest = Digest(family)

		response = issueTokens(grant, family, now)
		grantID = grant.ID

		return tx.MCPOAuthGrant().Update(grant.ID, grant)
	})
	if err != nil {
		log.Error().Err(err).Msg("failed to store an MCP OAuth grant")

		return nil, &TokenError{Code: "server_error", Description: "The tokens could not be issued."}
	}

	if refusal != nil {
		return nil, refusal
	}

	s.codes.mu.Lock()
	issued.grantID = grantID
	reused := issued.reused
	s.codes.mu.Unlock()

	// The code was presented a second time while this exchange was running.
	if reused {
		if err := s.deleteGrant(grantID); err != nil {
			log.Warn().Err(err).Msg("failed to revoke the grant of a code that was used twice")
		}

		return nil, invalidGrant("The code was used already.")
	}

	return response, nil
}

// verifyCodeChallenge checks a PKCE verifier (RFC 7636) against the S256
// challenge of the authorization request.
func verifyCodeChallenge(challenge, verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}

	sum := sha256.Sum256([]byte(verifier))

	return sameDigest(challenge, base64.RawURLEncoding.EncodeToString(sum[:]))
}

// issueTokens gives a grant a new access token and a new refresh token of
// its family and returns them. The caller stores the grant.
func issueTokens(grant *portainer.MCPOAuthGrant, family string, now time.Time) *TokenResponse {
	access, accessDigest := newToken(AccessTokenPrefix, grant.ID)
	refresh, refreshDigest := newRefreshToken(grant.ID, family)

	accessExpiry := now.Add(AccessTokenTTL)
	refreshExpiry := now.Add(RefreshTokenTTL)

	// Nothing outlives the grant.
	if end := time.Unix(grant.ExpiresAt, 0); accessExpiry.After(end) {
		accessExpiry = end
	}

	if end := time.Unix(grant.ExpiresAt, 0); refreshExpiry.After(end) {
		refreshExpiry = end
	}

	grant.AccessDigest, grant.AccessExpiresAt = accessDigest, accessExpiry.Unix()
	grant.RefreshDigest, grant.RefreshExpiresAt = refreshDigest, refreshExpiry.Unix()

	return &TokenResponse{
		AccessToken:  access,
		TokenType:    "Bearer",
		ExpiresIn:    max(int(accessExpiry.Sub(now).Seconds()), 0),
		RefreshToken: refresh,
		Scope:        grantedScope(grant.Write),
	}
}

// Refresh exchanges a refresh token for new tokens. The refresh token is
// replaced at every use (public clients, OAuth 2.1).
//
// An earlier refresh token of the grant that comes back means that two
// parties hold tokens of it, the client and someone who took one, and the
// grant is revoked. Which tokens are "earlier ones" does not depend on how
// many rotations lie in between: every refresh token of a grant carries the
// family part of the grant. The one exception is the token that was replaced
// last, within RefreshGrace of that rotation: two refreshes sent together, or
// one repeated after a lost answer, are refused and nothing else happens.
//
// What a token must show before anything is written: the grant it names
// exists, its family part is the grant's, and the client is the grant's. A
// string that only names a grant fails there, in a read transaction, and can
// neither end the grant nor hold up other writers.
func (s *Service) Refresh(clientID, refreshToken string, resources []string) (*TokenResponse, *TokenError) {
	if clientID == "" || refreshToken == "" {
		return nil, &TokenError{Code: "invalid_request", Description: "client_id and refresh_token are required."}
	}

	refused := invalidGrant("The refresh token is not valid.")

	id, ok := parseToken(RefreshTokenPrefix, refreshToken)
	if !ok {
		return nil, refused
	}

	family, _ := refreshFamily(refreshToken)
	familyDigest := Digest(family)

	belongs := func(grant *portainer.MCPOAuthGrant) bool {
		return sameDigest(grant.RefreshFamilyDigest, familyDigest) && grant.ClientID == clientID
	}

	plausible := false

	err := s.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		grant, err := tx.MCPOAuthGrant().Read(id)
		if err != nil {
			return ignoreNotFound(tx, err)
		}

		plausible = belongs(grant)

		return nil
	})
	if err != nil {
		log.Error().Err(err).Msg("failed to read an MCP OAuth grant")

		return nil, &TokenError{Code: "server_error", Description: "The tokens could not be issued."}
	}

	if !plausible {
		return nil, refused
	}

	now := s.now()
	digest := Digest(refreshToken)

	var (
		response *TokenResponse
		refusal  *TokenError
	)

	err = s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		grant, err := tx.MCPOAuthGrant().Read(id)
		if err != nil {
			refusal = refused

			return ignoreNotFound(tx, err)
		}

		// Checked again: the grant may have changed since it was read.
		if !belongs(grant) {
			refusal = refused

			return nil
		}

		if !sameDigest(grant.RefreshDigest, digest) {
			refusal = refused

			if sameDigest(grant.PreviousRefreshDigest, digest) && now.Sub(time.Unix(grant.RotatedAt, 0)) <= RefreshGrace {
				return nil
			}

			log.Warn().Int("grant", int(grant.ID)).Int("user", int(grant.UserID)).Str("client", grant.ClientID).
				Msg("an earlier MCP refresh token was presented again; the grant is revoked")

			return tx.MCPOAuthGrant().Delete(grant.ID)
		}

		cfg, err := configTx(tx)
		if err != nil {
			return err
		}

		if !cfg.Enabled || grant.Resource != cfg.Resource || !cfg.acceptsClient(grant.ClientID) ||
			grant.RefreshExpiresAt <= now.Unix() || grant.ExpiresAt <= now.Unix() {
			refusal = refused

			return nil
		}

		for _, resource := range resources {
			if !sameResource(resource, grant.Resource) {
				refusal = &TokenError{Code: "invalid_target", Description: "The refresh token was issued for " + grant.Resource + "."}

				return nil
			}
		}

		if exists, err := tx.User().Exists(grant.UserID); err != nil || !exists {
			refusal = refused

			return err
		}

		grant.PreviousRefreshDigest = grant.RefreshDigest
		grant.RotatedAt = now.Unix()
		grant.LastUsedAt = now.Unix()
		response = issueTokens(grant, family, now)

		return tx.MCPOAuthGrant().Update(grant.ID, grant)
	})
	if err != nil {
		log.Error().Err(err).Msg("failed to refresh an MCP OAuth grant")

		return nil, &TokenError{Code: "server_error", Description: "The tokens could not be issued."}
	}

	if refusal != nil {
		return nil, refusal
	}

	return response, nil
}

func ignoreNotFound(tx dataservices.DataStoreTx, err error) error {
	if tx.IsErrObjectNotFound(err) {
		return nil
	}

	return err
}

// Revoke ends the grant of a token (RFC 7009). Unknown tokens are ignored,
// without a write transaction.
func (s *Service) Revoke(token string) {
	prefix := AccessTokenPrefix
	if strings.HasPrefix(token, RefreshTokenPrefix) {
		prefix = RefreshTokenPrefix
	}

	id, ok := parseToken(prefix, token)
	if !ok {
		return
	}

	digest := Digest(token)

	current := func(grant *portainer.MCPOAuthGrant) bool {
		return sameDigest(grant.AccessDigest, digest) || sameDigest(grant.RefreshDigest, digest)
	}

	known := false

	err := s.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		grant, err := tx.MCPOAuthGrant().Read(id)
		if err != nil {
			return ignoreNotFound(tx, err)
		}

		known = current(grant)

		return nil
	})
	if err != nil || !known {
		return
	}

	err = s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		grant, err := tx.MCPOAuthGrant().Read(id)
		if err != nil {
			return ignoreNotFound(tx, err)
		}

		if !current(grant) {
			return nil
		}

		return tx.MCPOAuthGrant().Delete(grant.ID)
	})
	if err != nil {
		log.Warn().Err(err).Msg("failed to revoke an MCP OAuth grant")
	}
}

// AccessToken is what a valid access token stands for.
type AccessToken struct {
	GrantID portainer.MCPOAuthGrantID
	User    *portainer.User
	// ReadOnly is true unless the user allowed changes.
	ReadOnly  bool
	ExpiresAt time.Time
}

// VerifyAccessToken checks an access token presented to the MCP endpoint:
// the server is enabled, the token is the current one of its grant, neither
// has expired, the grant was made for the address the endpoint has now and
// for a client the settings still accept, and the user still exists.
func (s *Service) VerifyAccessToken(token string) (*AccessToken, error) {
	id, ok := parseToken(AccessTokenPrefix, token)
	if !ok {
		return nil, ErrInvalidToken
	}

	now := s.now()
	digest := Digest(token)

	var (
		verified *AccessToken
		lastUsed int64
	)

	err := s.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		cfg, err := configTx(tx)
		if err != nil {
			return err
		}

		if !cfg.Enabled {
			return ErrInvalidToken
		}

		grant, err := tx.MCPOAuthGrant().Read(id)
		if err != nil {
			if tx.IsErrObjectNotFound(err) {
				return ErrInvalidToken
			}

			return err
		}

		if !sameDigest(grant.AccessDigest, digest) || grant.AccessExpiresAt <= now.Unix() || grant.ExpiresAt <= now.Unix() ||
			grant.Resource != cfg.Resource || !cfg.acceptsClient(grant.ClientID) {
			return ErrInvalidToken
		}

		user, err := tx.User().Read(grant.UserID)
		if err != nil {
			if tx.IsErrObjectNotFound(err) {
				return ErrInvalidToken
			}

			return err
		}

		verified = &AccessToken{GrantID: grant.ID, User: user, ReadOnly: !grant.Write, ExpiresAt: time.Unix(grant.AccessExpiresAt, 0)}
		lastUsed = grant.LastUsedAt

		return nil
	})
	if err != nil {
		return nil, err
	}

	if now.Sub(time.Unix(lastUsed, 0)) > lastUsedGranularity {
		s.touch(id, digest, now)
	}

	return verified, nil
}

func (s *Service) touch(id portainer.MCPOAuthGrantID, digest string, now time.Time) {
	s.lastUsed.Lock()
	defer s.lastUsed.Unlock()

	err := s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		grant, err := tx.MCPOAuthGrant().Read(id)
		if err != nil {
			return ignoreNotFound(tx, err)
		}

		if !sameDigest(grant.AccessDigest, digest) || now.Sub(time.Unix(grant.LastUsedAt, 0)) <= lastUsedGranularity {
			return nil
		}

		grant.LastUsedAt = now.Unix()

		return tx.MCPOAuthGrant().Update(grant.ID, grant)
	})
	if err != nil {
		log.Debug().Err(err).Msg("failed to record the use of an MCP OAuth grant")
	}
}

func (s *Service) deleteGrant(id portainer.MCPOAuthGrantID) error {
	return s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return ignoreNotFound(tx, tx.MCPOAuthGrant().Delete(id))
	})
}

// pruneUserGrants removes the ended grants of a user and, when the user is
// at the limit, the ones used longest ago, so that one more fits.
func pruneUserGrants(tx dataservices.DataStoreTx, userID portainer.UserID, now time.Time) error {
	grants, err := tx.MCPOAuthGrant().GrantsByUserID(userID)
	if err != nil {
		return err
	}

	live := grants[:0]

	for _, grant := range grants {
		if grantEnded(&grant, now) {
			if err := tx.MCPOAuthGrant().Delete(grant.ID); err != nil {
				return err
			}

			continue
		}

		live = append(live, grant)
	}

	slices.SortFunc(live, func(a, b portainer.MCPOAuthGrant) int { return cmp.Compare(a.LastUsedAt, b.LastUsedAt) })

	for len(live) >= maxGrantsPerUser {
		if err := tx.MCPOAuthGrant().Delete(live[0].ID); err != nil {
			return err
		}

		live = live[1:]
	}

	return nil
}

// grantEnded tells whether nothing can be done with a grant anymore.
func grantEnded(grant *portainer.MCPOAuthGrant, now time.Time) bool {
	return grant.ExpiresAt <= now.Unix() || grant.RefreshExpiresAt <= now.Unix()
}

// Cleanup removes the grants that have ended and forgets the requests and
// codes that have expired. The server runs it periodically.
func (s *Service) Cleanup() {
	s.requests.sweep()
	s.codes.sweep()

	now := s.now()

	err := s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		grants, err := tx.MCPOAuthGrant().ReadAll(func(grant portainer.MCPOAuthGrant) bool { return grantEnded(&grant, now) })
		if err != nil {
			return err
		}

		for _, grant := range grants {
			if err := tx.MCPOAuthGrant().Delete(grant.ID); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		log.Warn().Err(err).Msg("failed to remove ended MCP OAuth grants")
	}
}

// GrantView is what the lists of connected applications show of a grant.
// It holds nothing a token could be derived from.
type GrantView struct {
	ID       portainer.MCPOAuthGrantID `json:"Id" example:"1"`
	UserID   portainer.UserID          `json:"UserID" example:"1"`
	Username string                    `json:"Username" example:"bob"`
	// ClientID and ClientName are those of the client at the time of consent.
	ClientID   string `json:"ClientID" example:"https://claude.ai/oauth/claude-code-client-metadata"`
	ClientName string `json:"ClientName" example:"Claude Code"`
	// RedirectHost is where the client received its authorization.
	RedirectHost string `json:"RedirectHost" example:"localhost:43123"`
	// Write is true when the application may make changes.
	Write      bool  `json:"Write" example:"false"`
	CreatedAt  int64 `json:"CreatedAt" example:"1766620800"`
	LastUsedAt int64 `json:"LastUsedAt" example:"1766620800"`
	ExpiresAt  int64 `json:"ExpiresAt" example:"1774396800"`
}

// Grants returns the connected applications of a user, or of everyone when
// all is true, newest first.
func (s *Service) Grants(userID portainer.UserID, all bool) ([]GrantView, error) {
	now := s.now()
	views := []GrantView{}

	err := s.dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		cfg, err := configTx(tx)
		if err != nil {
			return err
		}

		// Listed is what can still be used: not what has ended, was made
		// for another address of the endpoint, or for a client that an
		// administrator has removed since.
		grants, err := tx.MCPOAuthGrant().ReadAll(func(grant portainer.MCPOAuthGrant) bool {
			return (all || grant.UserID == userID) && !grantEnded(&grant, now) &&
				grant.Resource == cfg.Resource && cfg.acceptsClient(grant.ClientID)
		})
		if err != nil {
			return err
		}

		names := map[portainer.UserID]string{}

		for _, grant := range grants {
			name, ok := names[grant.UserID]
			if !ok {
				if user, err := tx.User().Read(grant.UserID); err == nil {
					name = user.Username
				}

				names[grant.UserID] = name
			}

			views = append(views, GrantView{
				ID:           grant.ID,
				UserID:       grant.UserID,
				Username:     name,
				ClientID:     grant.ClientID,
				ClientName:   grant.ClientName,
				RedirectHost: RedirectHost(grant.RedirectURI),
				Write:        grant.Write,
				CreatedAt:    grant.CreatedAt,
				LastUsedAt:   grant.LastUsedAt,
				ExpiresAt:    min(grant.ExpiresAt, grant.RefreshExpiresAt),
			})
		}

		return nil
	})

	slices.SortFunc(views, func(a, b GrantView) int {
		return cmp.Or(cmp.Compare(b.CreatedAt, a.CreatedAt), cmp.Compare(b.ID, a.ID))
	})

	return views, err
}

// RevokeGrant ends a connected application. Users end their own; an
// administrator ends anyone's.
func (s *Service) RevokeGrant(id portainer.MCPOAuthGrantID, userID portainer.UserID, admin bool) error {
	return s.dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		grant, err := tx.MCPOAuthGrant().Read(id)
		if err != nil {
			if tx.IsErrObjectNotFound(err) {
				return ErrGrantNotFound
			}

			return err
		}

		if grant.UserID != userID && !admin {
			return ErrGrantNotFound
		}

		return tx.MCPOAuthGrant().Delete(id)
	})
}
