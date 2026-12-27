package auth

import (
	"net"
	"net/http"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/proxy"
	"github.com/portainer/portainer/api/http/proxy/factory/kubernetes"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/kubernetes/cli"
	"github.com/portainer/portainer/api/oauth"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"

	"github.com/gorilla/mux"
)

// Handler is the HTTP handler used to handle authentication operations.
type Handler struct {
	*mux.Router
	DataStore     dataservices.DataStore
	CryptoService portainer.CryptoService
	JWTService    portainer.JWTService
	LDAPService   portainer.LDAPService
	OAuthService  portainer.OAuthService
	OAuthStates   *oauth.StateStore
	// TrustedProxies are the proxies whose X-Forwarded-Proto is believed. Empty: any peer, as before
	TrustedProxies []*net.IPNet
	// AuditService records the logins. nil records nothing
	AuditService                *audit.Service
	ProxyManager                *proxy.Manager
	KubernetesTokenCacheManager *kubernetes.TokenCacheManager
	KubernetesClientFactory     *cli.ClientFactory
	passwordStrengthChecker     security.PasswordStrengthChecker
	bouncer                     security.BouncerService
}

// NewHandler creates a handler to manage authentication operations.
func NewHandler(bouncer security.BouncerService, rateLimiter *security.RateLimiter, passwordStrengthChecker security.PasswordStrengthChecker, kubernetesClientFactory *cli.ClientFactory) *Handler {
	h := &Handler{
		Router:                  mux.NewRouter(),
		passwordStrengthChecker: passwordStrengthChecker,
		bouncer:                 bouncer,
		KubernetesClientFactory: kubernetesClientFactory,
		OAuthStates:             oauth.NewStateStore(),
	}

	h.Handle("/auth/oauth/login",
		rateLimiter.LimitAccess(bouncer.PublicAccess(httperror.LoggerHandler(h.oauthLogin)))).Methods(http.MethodGet)
	h.Handle("/auth/oauth/validate",
		rateLimiter.LimitAccess(bouncer.PublicAccess(h.recordLogin(h.validateOAuth)))).Methods(http.MethodPost)
	h.Handle("/auth",
		rateLimiter.LimitAccess(bouncer.PublicAccess(h.recordLogin(h.authenticate)))).Methods(http.MethodPost)
	h.Handle("/auth/logout",
		bouncer.PublicAccess(httperror.LoggerHandler(h.logout))).Methods(http.MethodPost)

	return h
}
