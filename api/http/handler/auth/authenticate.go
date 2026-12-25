package auth

import (
	"net/http"
	"strconv"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	httperrors "github.com/portainer/portainer/api/http/errors"
	"github.com/portainer/portainer/api/http/middlewares"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/internal/authorization"
	"github.com/portainer/portainer/api/oauth"
	"github.com/portainer/portainer/api/publicurl"
	"github.com/portainer/portainer/pkg/libhttp"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
	"github.com/portainer/portainer/pkg/libhttp/request"
	"github.com/portainer/portainer/pkg/libhttp/response"
	"github.com/portainer/portainer/pkg/namefold"

	"github.com/pkg/errors"
	"github.com/rs/zerolog/log"
)

type authenticatePayload struct {
	// Username
	Username string `example:"admin" validate:"required"`
	// Password
	Password string `example:"mypassword" validate:"required"`
}

type authenticateResponse struct {
	// JWT token used to authenticate against the API
	JWT string `json:"jwt" example:"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyzAB"`
}

func (payload *authenticatePayload) Validate(r *http.Request) error {
	if len(payload.Username) == 0 {
		return errors.New("Invalid username")
	}

	if len(payload.Password) == 0 {
		return errors.New("Invalid password")
	}

	return nil
}

// @id AuthenticateUser
// @summary Authenticate
// @description **Access policy**: public
// @description Use this environment(endpoint) to authenticate against Portainer using a username and password.
// @tags auth
// @accept json
// @produce json
// @param body body authenticatePayload true "Credentials used for authentication"
// @success 200 {object} authenticateResponse "Success"
// @failure 400 "Invalid request"
// @failure 422 "Invalid Credentials"
// @failure 500 "Server error"
// @router /auth [post]
func (handler *Handler) authenticate(rw http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	var payload authenticatePayload
	if err := request.DecodeAndValidateJSONPayload(r, &payload); err != nil {
		return httperror.BadRequest("Invalid request payload", err)
	}

	var settings *portainer.Settings
	if err := handler.DataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		settings, err = tx.Settings().Settings()
		return err
	}); err != nil {
		return httperror.InternalServerError("Unable to retrieve settings from the database", err)
	}

	user, err := handler.DataStore.User().UserByUsername(payload.Username)
	if err != nil {
		if !handler.DataStore.IsErrObjectNotFound(err) {
			return httperror.InternalServerError("Unable to retrieve a user with the specified username from the database", err)
		}

		if settings.AuthenticationMethod == portainer.AuthenticationInternal ||
			settings.AuthenticationMethod == portainer.AuthenticationOAuth ||
			(settings.AuthenticationMethod == portainer.AuthenticationLDAP && !settings.LDAPSettings.AutoCreateUsers) {
			// avoid username enumeration timing attack by creating a fake user
			// https://en.wikipedia.org/wiki/Timing_attack
			user = &portainer.User{
				Username: "portainer-fake-username",
				Password: "$2a$10$abcdefghijklmnopqrstuvwx..ABCDEFGHIJKLMNOPQRSTUVWXYZ12", // fake but valid format bcrypt hash
			}
		}
	}

	// Clear any existing user caches
	if user != nil {
		handler.KubernetesClientFactory.ClearUserClientCache(strconv.Itoa(int(user.ID)))
	}

	if user != nil && isUserInitialAdmin(user) || settings.AuthenticationMethod == portainer.AuthenticationInternal {
		return handler.authenticateInternal(rw, r, user, payload.Password, settings)
	}

	if settings.AuthenticationMethod == portainer.AuthenticationOAuth {
		if oauth.EffectiveInternalAuthPolicy(settings.InternalAuthPolicy) == portainer.InternalAuthPolicyNobody {
			return httperror.NewError(http.StatusUnprocessableEntity, "Only initial admin is allowed to login without oauth", httperrors.ErrUnauthorized)
		}

		// The password is checked before the policy and both failures give the same answer, so that the
		// response does not tell which usernames are administrators
		if err := handler.CryptoService.CompareHashAndData(user.Password, payload.Password); err != nil || !oauth.InternalLoginAllowed(settings, user) {
			return httperror.NewError(http.StatusUnprocessableEntity, "Invalid credentials", httperrors.ErrUnauthorized)
		}

		return handler.writeToken(rw, r, user, !handler.passwordStrengthChecker.Check(payload.Password), settings)
	}

	if settings.AuthenticationMethod == portainer.AuthenticationLDAP {
		return handler.authenticateLDAP(rw, r, user, payload.Username, payload.Password, &settings.LDAPSettings, settings)
	}

	return httperror.NewError(http.StatusUnprocessableEntity, "Login method is not supported", httperrors.ErrUnauthorized)
}

func isUserInitialAdmin(user *portainer.User) bool {
	return int(user.ID) == 1
}

func (handler *Handler) authenticateInternal(w http.ResponseWriter, r *http.Request, user *portainer.User, password string, settings *portainer.Settings) *httperror.HandlerError {
	if err := handler.CryptoService.CompareHashAndData(user.Password, password); err != nil {
		return httperror.NewError(http.StatusUnprocessableEntity, "Invalid credentials", httperrors.ErrUnauthorized)
	}

	forceChangePassword := !handler.passwordStrengthChecker.Check(password)

	return handler.writeToken(w, r, user, forceChangePassword, settings)
}

func (handler *Handler) authenticateLDAP(w http.ResponseWriter, r *http.Request, user *portainer.User, username, password string, ldapSettings *portainer.LDAPSettings, settings *portainer.Settings) *httperror.HandlerError {
	if err := handler.LDAPService.AuthenticateUser(username, password, ldapSettings); err != nil {
		if errors.Is(err, httperrors.ErrUnauthorized) {
			return httperror.NewError(http.StatusUnprocessableEntity, "Invalid credentials", httperrors.ErrUnauthorized)
		}

		return httperror.InternalServerError("Unable to authenticate user against LDAP", err)
	}

	if user == nil {
		user = &portainer.User{
			Username:                username,
			Role:                    portainer.StandardUserRole,
			PortainerAuthorizations: authorization.DefaultPortainerAuthorizations(),
		}

		if err := handler.DataStore.User().Create(user); err != nil {
			return httperror.InternalServerError("Unable to persist user inside the database", err)
		}
	}

	if err := handler.syncUserTeamsWithLDAPGroups(user, ldapSettings); err != nil {
		log.Warn().Err(err).Msg("unable to automatically sync user teams with ldap")
	}

	return handler.writeToken(w, r, user, false, settings)
}

func (handler *Handler) writeToken(w http.ResponseWriter, r *http.Request, user *portainer.User, forceChangePassword bool, settings *portainer.Settings) *httperror.HandlerError {
	tokenData := composeTokenData(user, forceChangePassword)

	return handler.persistAndWriteToken(w, r, tokenData, settings)
}

func (handler *Handler) persistAndWriteToken(w http.ResponseWriter, r *http.Request, tokenData *portainer.TokenData, settings *portainer.Settings) *httperror.HandlerError {
	token, expirationTime, err := handler.JWTService.GenerateToken(tokenData)
	if err != nil {
		return httperror.InternalServerError("Unable to generate JWT token", err)
	}

	security.AddAuthCookie(w, token, expirationTime, handler.authCookieScope(r, settings))

	return response.JSON(w, &authenticateResponse{JWT: token})
}

// throughPublicURL tells whether the request came in through the public URL, as opposed to Portainer's
// own address, which stays usable next to a gateway (and is the way back in when the public URL is wrong).
// The signal is the host the browser asked for: the Host header, which a gateway is expected to forward,
// or X-Forwarded-Host when it comes from a trusted proxy that rewrites Host. A gateway that rewrites Host
// without being declared is not recognised, and its users get the cookies of a direct access: wider, but
// sent back, where a cookie scoped to the wrong address would never be.
func (handler *Handler) throughPublicURL(r *http.Request, settings *portainer.Settings) bool {
	if !publicurl.IsSet(settings.PublicURL) {
		return false
	}

	host := r.Host

	if len(handler.TrustedProxies) > 0 {
		if peer := libhttp.ParseRequestIP(r.RemoteAddr); peer != nil && libhttp.IsTrustedProxy(peer, handler.TrustedProxies) {
			if forwarded := libhttp.LastCommaSeparated(r.Header.Get("X-Forwarded-Host")); forwarded != "" {
				host = forwarded
			}
		}
	}

	return publicurl.MatchesHost(settings.PublicURL, host)
}

// publicURLOf returns the public URL when it applies to the request, and "" otherwise: everything derived
// from it then falls back to what Portainer does without one.
func (handler *Handler) publicURLOf(r *http.Request, settings *portainer.Settings) string {
	if handler.throughPublicURL(r, settings) {
		return settings.PublicURL
	}

	return ""
}

// isSecureCookie tells whether the user reaches Portainer over HTTPS: the listener is TLS, the request
// came through an https public URL, a proxy says so (any peer when no trusted proxy is configured, as
// before; only the trusted ones otherwise), or the administrator forces it.
func (handler *Handler) isSecureCookie(r *http.Request, settings *portainer.Settings) bool {
	return r.TLS != nil ||
		publicurl.IsHTTPS(handler.publicURLOf(r, settings)) ||
		middlewares.IsHTTPSRequest(r, handler.TrustedProxies) ||
		settings.ForceSecureCookies
}

// authCookieScope scopes the session cookie to the public URL for the requests that came through it
func (handler *Handler) authCookieScope(r *http.Request, settings *portainer.Settings) security.AuthCookieScope {
	return security.AuthCookieScope{
		Secure: handler.isSecureCookie(r, settings),
		Path:   publicurl.CookiePath(handler.publicURLOf(r, settings)),
	}
}

func (handler *Handler) syncUserTeamsWithLDAPGroups(user *portainer.User, settings *portainer.LDAPSettings) error {
	// only sync if there is a group base DN
	if len(settings.GroupSearchSettings) == 0 || len(settings.GroupSearchSettings[0].GroupBaseDN) == 0 {
		return nil
	}

	teams, err := handler.DataStore.Team().ReadAll()
	if err != nil {
		return err
	}

	userGroups, err := handler.LDAPService.GetUserGroups(user.Username, settings)
	if err != nil {
		return err
	}

	userMemberships, err := handler.DataStore.TeamMembership().TeamMembershipsByUserID(user.ID)
	if err != nil {
		return err
	}

	for _, team := range teams {
		if !teamExists(team.Name, userGroups) || teamMembershipExists(team.ID, userMemberships) {
			continue
		}

		membership := &portainer.TeamMembership{
			UserID: user.ID,
			TeamID: team.ID,
			Role:   portainer.TeamMember,
		}

		if err := handler.DataStore.TeamMembership().Create(membership); err != nil {
			return err
		}
	}

	return nil
}

func teamExists(teamName string, ldapGroups []string) bool {
	for _, group := range ldapGroups {
		if namefold.Equal(group, teamName) {
			return true
		}
	}

	return false
}

func teamMembershipExists(teamID portainer.TeamID, memberships []portainer.TeamMembership) bool {
	for _, membership := range memberships {
		if membership.TeamID == teamID {
			return true
		}
	}

	return false
}

func composeTokenData(user *portainer.User, forceChangePassword bool) *portainer.TokenData {
	return &portainer.TokenData{
		ID:                  user.ID,
		Username:            user.Username,
		Role:                user.Role,
		ForceChangePassword: forceChangePassword,
	}
}
