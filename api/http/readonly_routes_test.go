package http

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/http/handler"
	"github.com/portainer/portainer/api/http/handler/auth"
	"github.com/portainer/portainer/api/http/handler/backup"
	"github.com/portainer/portainer/api/http/handler/customtemplates"
	dockerhandler "github.com/portainer/portainer/api/http/handler/docker"
	"github.com/portainer/portainer/api/http/handler/edgegroups"
	"github.com/portainer/portainer/api/http/handler/edgejobs"
	"github.com/portainer/portainer/api/http/handler/edgestacks"
	"github.com/portainer/portainer/api/http/handler/endpointedge"
	"github.com/portainer/portainer/api/http/handler/endpointgroups"
	"github.com/portainer/portainer/api/http/handler/endpointproxy"
	"github.com/portainer/portainer/api/http/handler/endpoints"
	"github.com/portainer/portainer/api/http/handler/file"
	"github.com/portainer/portainer/api/http/handler/gitops"
	"github.com/portainer/portainer/api/http/handler/helm"
	kubehandler "github.com/portainer/portainer/api/http/handler/kubernetes"
	"github.com/portainer/portainer/api/http/handler/ldap"
	"github.com/portainer/portainer/api/http/handler/mcp"
	mcpoauthhandler "github.com/portainer/portainer/api/http/handler/mcpoauth"
	"github.com/portainer/portainer/api/http/handler/motd"
	"github.com/portainer/portainer/api/http/handler/notifications"
	"github.com/portainer/portainer/api/http/handler/registries"
	"github.com/portainer/portainer/api/http/handler/resourcecontrols"
	"github.com/portainer/portainer/api/http/handler/roles"
	"github.com/portainer/portainer/api/http/handler/settings"
	sslhandler "github.com/portainer/portainer/api/http/handler/ssl"
	"github.com/portainer/portainer/api/http/handler/stacks"
	"github.com/portainer/portainer/api/http/handler/storybook"
	"github.com/portainer/portainer/api/http/handler/system"
	"github.com/portainer/portainer/api/http/handler/tags"
	"github.com/portainer/portainer/api/http/handler/teammemberships"
	"github.com/portainer/portainer/api/http/handler/teams"
	"github.com/portainer/portainer/api/http/handler/templates"
	"github.com/portainer/portainer/api/http/handler/upload"
	"github.com/portainer/portainer/api/http/handler/useractivity"
	"github.com/portainer/portainer/api/http/handler/users"
	"github.com/portainer/portainer/api/http/handler/webhooks"
	"github.com/portainer/portainer/api/http/handler/websocket"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/mcpoauth"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The headers through which recordingBouncer reports what reached it.
const (
	headerAccess   = "X-Test-Access"
	headerRoute    = "X-Test-Route"
	headerDecision = "X-Test-Decision"

	accessPublic = "public"
	decisionRead = "read"
)

// recordingBouncer stands where the bouncer stands in every handler. It does
// not authenticate and does not call the handler behind it: it reports which
// route the routers matched and what the read-only check says about the
// request, which is what the real bouncer asks for a read-only API key.
type recordingBouncer struct {
	security.BouncerService
}

func (recordingBouncer) record(access string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(headerAccess, access)

		if route := mux.CurrentRoute(r); route != nil {
			template, _ := route.GetPathTemplate()
			w.Header().Set(headerRoute, template)
		}

		decision := decisionRead
		if err := security.CheckReadOnlyRequest(r); err != nil {
			decision = err.Error()
		}

		w.Header().Set(headerDecision, decision)
		w.WriteHeader(http.StatusNoContent)
	})
}

func (b recordingBouncer) PublicAccess(http.Handler) http.Handler     { return b.record(accessPublic) }
func (b recordingBouncer) AdminAccess(http.Handler) http.Handler      { return b.record("admin") }
func (b recordingBouncer) RestrictedAccess(http.Handler) http.Handler { return b.record("restricted") }
func (b recordingBouncer) TeamLeaderAccess(http.Handler) http.Handler { return b.record("teamleader") }
func (b recordingBouncer) AuthenticatedAccess(http.Handler) http.Handler {
	return b.record("authenticated")
}
func (b recordingBouncer) AuthenticatedAccessAllowingKubeconfig(http.Handler) http.Handler {
	return b.record("authenticated")
}

// EdgeComputeOperation checks a setting and authenticates nobody: the access
// level is the middleware it is combined with.
func (recordingBouncer) EdgeComputeOperation(next http.Handler) http.Handler { return next }
func (recordingBouncer) DisableCSP()                                         {}
func (recordingBouncer) RevokeJWT(string)                                    {}

// newRouteWalkHandler assembles the API handler as Server.Start does, with
// the recording bouncer and without the services behind the handlers: only
// the routing is under test.
func newRouteWalkHandler(t *testing.T) *handler.Handler {
	t.Helper()

	_, store := datastore.MustNewTestStore(t, true, false)
	bouncer := recordingBouncer{}
	rateLimiter := security.NewRateLimiter(10, time.Second, time.Hour, nil)

	// Some routers look the environment up before they ask the bouncer.
	require.NoError(t, store.Endpoint().Create(&portainer.Endpoint{ID: 1, Name: "local", Type: portainer.DockerEnvironment}))

	return &handler.Handler{
		AuthHandler:            auth.NewHandler(bouncer, rateLimiter, nil, nil),
		BackupHandler:          backup.NewHandler(bouncer, store, nil, "", nil, nil),
		CustomTemplatesHandler: customtemplates.NewHandler(bouncer, store, nil, nil),
		DockerHandler:          dockerhandler.NewHandler(bouncer, nil, store, nil, nil),
		EdgeGroupsHandler:      edgegroups.NewHandler(bouncer),
		EdgeJobsHandler:        edgejobs.NewHandler(bouncer),
		EdgeStacksHandler:      edgestacks.NewHandler(bouncer, store, nil),
		EndpointEdgeHandler:    endpointedge.NewHandler(bouncer, store, nil, nil),
		EndpointGroupHandler:   endpointgroups.NewHandler(bouncer),
		EndpointHandler:        endpoints.NewHandler(bouncer),
		EndpointHelmHandler:    helm.NewHandler(bouncer, store, nil, nil, nil, nil),
		EndpointProxyHandler:   endpointproxy.NewHandler(bouncer),
		GitOperationHandler:    gitops.NewHandler(bouncer, store, nil, nil, nil, nil),
		HelmTemplatesHandler:   helm.NewTemplateHandler(bouncer, nil),
		KubernetesHandler:      kubehandler.NewHandler(bouncer, nil, store, nil, nil, nil, nil),
		FileHandler:            file.NewHandler(t.TempDir(), false, func() bool { return false }),
		LDAPHandler:            ldap.NewHandler(bouncer),
		MCPHandler:             mcp.NewHandler(bouncer, store, inprocess.NewDispatcher(), nil),
		// Without limits: its routes are in front of the bouncer, and the
		// walk sends more requests than a client may.
		MCPOAuthHandler:        mcpoauthhandler.NewHandler(bouncer, mcpoauth.NewService(store), mcpoauthhandler.Limits{PerSecond: 1e6, Burst: 1e6, TokenPerSecond: 1e6, TokenBurst: 1e6}),
		MOTDHandler:            motd.NewHandler(bouncer, nil),
		NotificationHandler:    notifications.NewHandler(bouncer, nil, nil),
		RegistryHandler:        registries.NewHandler(bouncer),
		ResourceControlHandler: resourcecontrols.NewHandler(bouncer),
		RoleHandler:            roles.NewHandler(bouncer),
		SettingsHandler:        settings.NewHandler(bouncer),
		SSLHandler:             sslhandler.NewHandler(bouncer),
		StackHandler:           stacks.NewHandler(bouncer, nil),
		StorybookHandler:       storybook.NewHandler(t.TempDir()),
		SystemHandler:          system.NewHandler(bouncer, nil, store, nil),
		TagHandler:             tags.NewHandler(bouncer),
		TeamMembershipHandler:  teammemberships.NewHandler(bouncer),
		TeamHandler:            teams.NewHandler(bouncer),
		TemplatesHandler:       templates.NewHandler(bouncer),
		UploadHandler:          upload.NewHandler(bouncer),
		UserActivityHandler:    useractivity.NewHandler(bouncer, nil),
		UserHandler:            users.NewHandler(bouncer, rateLimiter, nil, nil),
		WebSocketHandler:       websocket.NewHandler(nil, bouncer),
		WebhookHandler:         webhooks.NewHandler(bouncer),
	}
}

// Handlers that are not a router, and why they have no route to classify.
var handlersWithoutRouter = map[string]string{
	"FileHandler":      "static files, not behind the bouncer",
	"StorybookHandler": "static files, not behind the bouncer",
	"MCPHandler":       "the exact path /api/mcp; a read-only key may POST to it (TestCheckReadOnlyRequest) and is served the read-only tools",
	"UserHelmHandler":  "not assembled by the server",
}

type walkedRoute struct {
	handler  string
	template string
	prefix   bool
	sample   string
	// parent is the template of the prefix route in which the router of
	// this route is nested, when it is.
	parent string
	router *mux.Router
}

// outcome is what happened to a request that was sent through the handler.
type outcome struct {
	status   int
	access   string
	route    string
	decision string
	panicked bool
}

func (o outcome) reachedBouncer() bool { return o.access != "" }

func (o outcome) refused() bool {
	return o.reachedBouncer() && o.access != accessPublic && o.decision != decisionRead
}

func sendGET(t *testing.T, h http.Handler, target string) outcome {
	t.Helper()

	return send(t, h, http.MethodGet, target)
}

func send(t *testing.T, h http.Handler, method, target string) (result outcome) {
	t.Helper()

	// The request is parsed from a request line, as the server does it, so
	// that RequestURI and URL are what a handler sees in production.
	r := httptest.NewRequest(method, target, nil)

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	r = r.WithContext(ctx)

	rec := httptest.NewRecorder()

	defer func() {
		// A handler that is not behind the bouncer runs without its
		// services here.
		if recover() != nil {
			result = outcome{panicked: true}
		}
	}()

	h.ServeHTTP(rec, r)

	return outcome{
		status:   rec.Code,
		access:   rec.Header().Get(headerAccess),
		route:    rec.Header().Get(headerRoute),
		decision: rec.Header().Get(headerDecision),
	}
}

var templateVariable = regexp.MustCompile(`\{[^{}]*(\{[^{}]*\}[^{}]*)*\}`)

// sampleValue is a value for a variable of a route template: the first
// alternative of "{name:a|b}", otherwise "1".
func sampleValue(variable string) string {
	_, pattern, found := strings.Cut(strings.Trim(variable, "{}"), ":")
	if !found {
		return "1"
	}

	first, _, _ := strings.Cut(pattern, "|")
	if regexp.MustCompile(`^[a-z_]+$`).MatchString(first) {
		return first
	}

	return "1"
}

// routerOf returns the router that a handler is or embeds.
func routerOf(h any) (*mux.Router, bool) {
	if router, ok := h.(*mux.Router); ok {
		return router, router != nil
	}

	value := reflect.ValueOf(h)
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return nil, false
	}

	field := value.Elem().FieldByName("Router")
	if !field.IsValid() || !field.CanInterface() {
		return nil, false
	}

	router, ok := reflect.TypeAssert[*mux.Router](field)

	return router, ok && router != nil
}

// walkGETRoutes lists every route of every router of the handler that
// accepts GET. A route without a method restriction accepts GET. A route
// whose handler is itself a router is listed, and so are the routes of that
// router.
func walkGETRoutes(t *testing.T, h *handler.Handler) []walkedRoute {
	t.Helper()

	return walkRoutes(t, h, http.MethodGet, http.MethodHead)
}

// walkRoutes lists the routes that accept one of the methods, as walkGETRoutes does.
func walkRoutes(t *testing.T, h *handler.Handler, accepted ...string) []walkedRoute {
	t.Helper()

	var routes []walkedRoute

	var walk func(name string, router *mux.Router, parent string)

	walk = func(name string, router *mux.Router, parent string) {
		err := router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
			if route.GetHandler() == nil {
				return nil
			}

			if methods, err := route.GetMethods(); err == nil && !slices.ContainsFunc(accepted, func(method string) bool { return slices.Contains(methods, method) }) {
				return nil
			}

			template, err := route.GetPathTemplate()
			if err != nil {
				return fmt.Errorf("%s has a route without a path", name)
			}

			expression, err := route.GetPathRegexp()
			if err != nil {
				return err
			}

			routes = append(routes, walkedRoute{
				handler:  name,
				template: template,
				prefix:   !strings.HasSuffix(expression, "$"),
				sample:   templateVariable.ReplaceAllStringFunc(template, sampleValue),
				parent:   parent,
				router:   router,
			})

			if nested, ok := routerOf(route.GetHandler()); ok {
				outer := parent
				if outer == "" {
					outer = template
				}

				walk(name, nested, outer)
			}

			return nil
		})
		require.NoError(t, err)
	}

	value := reflect.ValueOf(h).Elem()
	for i := range value.NumField() {
		name := value.Type().Field(i).Name
		field := value.Field(i)

		if _, ok := handlersWithoutRouter[name]; ok {
			continue
		}

		require.Falsef(t, field.IsNil(), "%s is not assembled by newRouteWalkHandler: add it there as Server.Start builds it", name)

		router, ok := routerOf(field.Interface())
		require.Truef(t, ok, "%s has no Router: walk it or add it to handlersWithoutRouter with what it serves", name)

		walk(name, router, "")
	}

	return routes
}

// The prefixes under which the top-level handler mounts its routers.
var mountPoints = []string{"/api", "/api/endpoints", ""}

// locate sends the sample path of a route through the top-level handler
// under each mount point, and returns the path under which the routers
// matched this route and the bouncer was reached.
//
// The bouncer of a router that is nested in a prefix route answers at that
// prefix route. Such a route is located when the request reached the bouncer
// there and its own router matches the path to it.
func locate(t *testing.T, h http.Handler, route walkedRoute) (string, outcome, bool) {
	t.Helper()

	for _, mount := range mountPoints {
		suffixes := []string{""}
		if route.prefix {
			// The top-level handler only sends a path to the proxies when
			// something follows the name of the API.
			suffixes = append(suffixes, "/x")
		}

		for _, suffix := range suffixes {
			result := sendGET(t, h, mount+route.sample+suffix)
			if !result.reachedBouncer() {
				continue
			}

			if result.route == route.template {
				return mount + route.template, result, true
			}

			if route.parent != "" && result.route == route.parent && matchesOwnRouter(route, route.sample+suffix) {
				return mount + route.template, result, true
			}
		}
	}

	return "", outcome{}, false
}

func matchesOwnRouter(route walkedRoute, path string) bool {
	var match mux.RouteMatch

	if !route.router.Match(httptest.NewRequest(http.MethodGet, path, nil), &match) || match.Route == nil {
		return false
	}

	template, _ := match.Route.GetPathTemplate()

	return template == route.template
}

// TestReadOnly_everyRegisteredGETRouteIsClassified walks the routers of the
// API as the server assembles them. Every route that accepts GET has to be
// classified in readOnlyRoutes, and the read-only check has to decide as
// classified for a request that the routers send to it: a new route fails
// here until someone has decided whether a read-only API key may call it.
func TestReadOnly_everyRegisteredGETRouteIsClassified(t *testing.T) {
	h := newRouteWalkHandler(t)
	routes := walkGETRoutes(t, h)

	seen := map[string]bool{}
	var unclassified []string

	for _, route := range routes {
		key, result, reached := locate(t, h, route)
		if !reached {
			key = route.handler + " " + route.template
		}

		seen[key] = true

		class, ok := readOnlyRoutes[key]
		if !ok {
			found := "notBehindBouncer"
			if reached {
				found = result.access + ", " + result.decision
			}

			unclassified = append(unclassified, fmt.Sprintf("%q (%s)", key, found))

			continue
		}

		switch class {
		case notBehindBouncer:
			assert.Falsef(t, reached, "%s is classified as not behind the bouncer, but reached it", key)
		case public:
			assert.Truef(t, reached && result.access == accessPublic, "%s is classified as public, got access %q", key, result.access)
		default:
			require.Truef(t, reached, "%s did not reach the bouncer", key)
			assert.NotEqualf(t, accessPublic, result.access, "%s is public: a read-only key is not checked there", key)
			assert.Equalf(t, class.decision(), result.decision, "%s", key)
		}

		if route.prefix && reached {
			checkPrefixRoute(t, h, route, key, class)
		}
	}

	sort.Strings(unclassified)
	assert.Emptyf(t, unclassified, "GET routes without a classification in readOnlyRoutes:\n%s", strings.Join(unclassified, "\n"))

	for key := range readOnlyRoutes {
		assert.Truef(t, seen[key], "%s is classified but no longer registered", key)
	}

	if os.Getenv("READONLY_ROUTES_DUMP") != "" {
		for _, line := range unclassified {
			fmt.Println("DUMP", line)
		}
	}
}

// checkPrefixRoute probes what else a prefix route matches: the prefix with
// a suffix and with more segments. Whatever the routers send to the route
// must get the decision of the route, or a refusal.
func checkPrefixRoute(t *testing.T, h http.Handler, route walkedRoute, key string, class routeClass) {
	t.Helper()

	mount := strings.TrimSuffix(key, route.template)
	matched := 0

	for _, suffix := range []string{"", "x", "/x", "/x/y", "x/x", "x" + route.sample + "/x", "/", "/x/"} {
		target := mount + route.sample + suffix

		result := sendGET(t, h, target)
		if !result.reachedBouncer() {
			continue
		}

		if result.route != route.template && (route.parent == "" || result.route != route.parent || !matchesOwnRouter(route, route.sample+suffix)) {
			continue
		}

		matched++

		if class == public {
			continue
		}

		if class.decision() == decisionRead {
			// A stricter answer than the route's is acceptable.
			continue
		}

		assert.Equalf(t, class.decision(), result.decision, "GET %s is routed to %s and must be refused like it", target, key)
	}

	assert.Positivef(t, matched, "no probe reached the prefix route %s", key)
}

// TestReadOnly_routedRequests sends requests through the top-level handler
// and checks both where the routers send them and what the read-only check
// says: the two have to be about the same request.
func TestReadOnly_routedRequests(t *testing.T) {
	h := newRouteWalkHandler(t)

	const (
		dockerProxy     = "/{id}/docker"
		kubernetesProxy = "/{id}/kubernetes"
		agentDocker     = "/{id}/agent/docker"
		agentKubernetes = "/{id}/agent/kubernetes"
		agentHost       = "/{id}/agent/host"
		kubeconfig      = "/kubernetes/config"
		gitlabProxy     = "/registries/proxies/gitlab"
	)

	credentialErr := security.ErrReadOnlyCredential.Error()
	sessionErr := security.ErrReadOnlySession.Error()
	relayErr := security.ErrReadOnlyRelay.Error()
	pathErr := security.ErrReadOnlyPath.Error()
	methodErr := security.ErrReadOnlyMethod.Error()

	tests := []struct {
		name   string
		method string
		target string
		// route is the template of the route that has to match; empty when
		// the request must not reach the bouncer at all.
		route    string
		decision string
	}{
		// The kubeconfig route is registered as an exact path. The check
		// refuses the whole prefix all the same (TestCheckReadOnlyRequest).
		{name: "kubeconfig", target: "/api/kubernetes/config", route: kubeconfig, decision: credentialErr},
		{name: "kubeconfig with a query", target: "/api/kubernetes/config?ids=1", route: kubeconfig, decision: credentialErr},
		{name: "kubeconfig with a suffix is not routed", target: "/api/kubernetes/configx"},
		{name: "kubeconfig with a segment is not routed", target: "/api/kubernetes/config/x"},
		{name: "kubeconfig with a trailing slash is not routed", target: "/api/kubernetes/config/"},
		{name: "kubeconfig, a letter encoded", target: "/api/kubernetes/%63onfig", route: kubeconfig, decision: pathErr},
		{name: "kubeconfig, a slash encoded", target: "/api/kubernetes%2Fconfig", route: kubeconfig, decision: pathErr},
		{name: "kubeconfig in upper case is not routed", target: "/api/kubernetes/CONFIG"},
		{name: "kubeconfig under a base path is not routed", target: "/portainer/api/kubernetes/config"},
		{name: "kubeconfig in absolute form", target: "http://portainer.example/api/kubernetes/config", route: kubeconfig, decision: credentialErr},

		// The proxies of an environment, and their agent forms.
		{name: "docker list", target: "/api/endpoints/1/docker/containers/json", route: dockerProxy, decision: decisionRead},
		{name: "docker attach over websocket", target: "/api/endpoints/1/docker/containers/a/attach/ws", route: dockerProxy, decision: sessionErr},
		{name: "agent docker list", target: "/api/endpoints/1/agent/docker/containers/json", route: agentDocker, decision: decisionRead},
		{name: "agent docker attach over websocket", target: "/api/endpoints/1/agent/docker/containers/a/attach/ws", route: agentDocker, decision: sessionErr},
		{name: "docker create", method: http.MethodPost, target: "/api/endpoints/1/docker/containers/create", route: dockerProxy, decision: methodErr},
		{name: "kubernetes list", target: "/api/endpoints/1/kubernetes/api/v1/pods", route: kubernetesProxy, decision: decisionRead},
		{name: "kubernetes exec", target: "/api/endpoints/1/kubernetes/api/v1/namespaces/a/pods/b/exec", route: kubernetesProxy, decision: sessionErr},
		{name: "kubernetes pod proxy", target: "/api/endpoints/1/kubernetes/api/v1/namespaces/a/pods/b/proxy/admin", route: kubernetesProxy, decision: relayErr},
		{name: "agent kubernetes list", target: "/api/endpoints/1/agent/kubernetes/api/v1/pods", route: agentKubernetes, decision: decisionRead},
		{name: "agent kubernetes exec", target: "/api/endpoints/1/agent/kubernetes/api/v1/namespaces/a/pods/b/exec", route: agentKubernetes, decision: sessionErr},
		{name: "agent kubernetes attach", target: "/api/endpoints/1/agent/kubernetes/api/v1/namespaces/a/pods/b/attach", route: agentKubernetes, decision: sessionErr},
		{name: "agent kubernetes port-forward", target: "/api/endpoints/1/agent/kubernetes/api/v1/namespaces/a/pods/b/portforward", route: agentKubernetes, decision: sessionErr},
		{name: "agent kubernetes pod proxy", target: "/api/endpoints/1/agent/kubernetes/api/v1/namespaces/a/pods/b/proxy/admin", route: agentKubernetes, decision: relayErr},
		{name: "agent kubernetes service proxy", target: "/api/endpoints/1/agent/kubernetes/api/v1/namespaces/a/services/b:80/proxy/", route: agentKubernetes, decision: relayErr},
		{name: "agent kubernetes node proxy", target: "/api/endpoints/1/agent/kubernetes/api/v1/nodes/n/proxy/pods", route: agentKubernetes, decision: relayErr},
		{name: "agent host information", target: "/api/endpoints/1/agent/host/info", route: agentHost, decision: decisionRead},
		{name: "agent host, written to", method: http.MethodPost, target: "/api/endpoints/1/agent/host/x", route: agentHost, decision: methodErr},

		// The proxy routes are prefix routes too: what follows the name of
		// the API is not what the API receives.
		{name: "docker with a suffix", target: "/api/endpoints/1/dockerx/docker/containers/json", route: dockerProxy, decision: pathErr},
		{name: "kubernetes with a suffix", target: "/api/endpoints/1/kubernetesx/kubernetes/api/v1/namespaces/a/pods/b/proxy/x", route: kubernetesProxy, decision: pathErr},
		{name: "agent kubernetes with a suffix", target: "/api/endpoints/1/agent/kubernetesx/api/v1/namespaces/a/pods/b/proxy/x", route: agentKubernetes, decision: pathErr},
		{name: "docker hub limits are not the docker proxy", target: "/api/endpoints/1/dockerhub/1", route: "/endpoints/{id}/dockerhub/{registryId}", decision: decisionRead},
		{name: "helm is not the kubernetes proxy", target: "/api/endpoints/1/kubernetes/helm/exec", route: "/{id}/kubernetes/helm/{release}", decision: decisionRead},

		// A path that can be read in two ways is refused, or is not routed.
		{name: "kubernetes exec, a letter encoded", target: "/api/endpoints/1/kubernetes/api/v1/namespaces/a/pods/b/e%78ec", route: kubernetesProxy, decision: pathErr},
		{name: "kubernetes exec, a slash encoded", target: "/api/endpoints/1/kubernetes/api/v1/namespaces/a/pods%2Fb%2Fexec", route: kubernetesProxy, decision: pathErr},
		// Decoded once, by the router and by the Kubernetes API alike: a
		// pod whose name contains "%2F", and no proxy subresource.
		{name: "kubernetes pod proxy, a slash encoded twice", target: "/api/endpoints/1/kubernetes/api/v1/namespaces/a/pods/b%252Fproxy/x", route: kubernetesProxy, decision: decisionRead},
		{name: "kubernetes exec in upper case", target: "/api/endpoints/1/kubernetes/api/v1/namespaces/a/pods/b/EXEC", route: kubernetesProxy, decision: sessionErr},
		{name: "kubernetes, a doubled slash is redirected", target: "/api/endpoints/1/kubernetes//api/v1/namespaces/a/pods/b/exec"},
		{name: "kubernetes, a dot segment is redirected", target: "/api/endpoints/1/kubernetes/api/v1/./namespaces/a/pods/b/exec"},
		{name: "kubernetes, a parent segment is redirected", target: "/api/endpoints/1/kubernetes/api/x/../v1/namespaces/a/pods/b/exec"},
		{name: "kubeconfig, a doubled slash is redirected", target: "/api/kubernetes//config"},
		{name: "kubeconfig behind a parent segment is redirected", target: "/api/kubernetes/1/../config"},
		{name: "a doubled slash in front is not routed", target: "//api/kubernetes/config"},

		{name: "console", target: "/api/websocket/exec?endpointId=1&id=a", route: "/websocket/exec", decision: sessionErr},
		{name: "console with a suffix", target: "/api/websocket/execx", route: "/websocket/exec", decision: sessionErr},
		{name: "gitlab relay", target: "/api/registries/proxies/gitlab/api/v4/projects", route: gitlabProxy, decision: relayErr},
		{name: "gitlab relay with a suffix", target: "/api/registries/proxies/gitlabx", route: gitlabProxy, decision: relayErr},

		// The MCP endpoint is one exact path.
		{name: "MCP with a trailing slash is not routed", method: http.MethodPost, target: "/api/mcp/"},
		{name: "below MCP is not routed", method: http.MethodPost, target: "/api/mcp/x"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method := tt.method
			if method == "" {
				method = http.MethodGet
			}

			result := send(t, h, method, tt.target)

			if tt.route == "" {
				assert.Falsef(t, result.reachedBouncer(), "reached the bouncer at %q with %q", result.route, result.decision)

				return
			}

			require.True(t, result.reachedBouncer(), "did not reach the bouncer: status %d", result.status)

			assert.Equal(t, tt.route, result.route)
			assert.Equal(t, tt.decision, result.decision)
		})
	}
}

// TestReadOnly_variantsOfRefusedPaths rewrites each refused request in the
// ways in which a router and a check can come to read a path differently.
// Whatever still reaches the bouncer has to be refused.
func TestReadOnly_variantsOfRefusedPaths(t *testing.T) {
	h := newRouteWalkHandler(t)

	refused := []string{
		"/api/kubernetes/config",
		"/api/websocket/exec",
		"/api/websocket/kubernetes-shell",
		"/api/kubernetes/1/ingresscontrollers",
		"/api/kubernetes/1/namespaces/a/ingresscontrollers",
		"/api/registries/proxies/gitlab/api/v4/projects",
		"/api/endpoints/1/docker/containers/a/attach/ws",
		"/api/endpoints/1/agent/docker/containers/a/attach/ws",
		"/api/endpoints/1/kubernetes/api/v1/namespaces/a/pods/b/exec",
		"/api/endpoints/1/kubernetes/api/v1/namespaces/a/pods/b/proxy/x",
		"/api/endpoints/1/agent/kubernetes/api/v1/namespaces/a/pods/b/attach",
		"/api/endpoints/1/agent/kubernetes/api/v1/namespaces/a/services/b/proxy/x",
		"/api/endpoints/1/agent/kubernetes/api/v1/nodes/n/proxy/x",
	}

	reached := 0

	for _, path := range refused {
		base := sendGET(t, h, path)
		require.Truef(t, base.refused(), "%s is not refused as it is: %q", path, base.decision)

		for _, variant := range pathVariants(path) {
			result := sendGET(t, h, variant)
			if !result.reachedBouncer() {
				continue
			}

			reached++

			assert.Truef(t, result.refused(), "GET %s reaches the bouncer at %q and is not refused", variant, result.route)
		}
	}

	assert.Positive(t, reached, "no variant reached the bouncer: the variants test nothing")
}

// pathVariants spells a path differently at every slash and segment without
// naming something else: encoded, doubled, with dot segments, in another
// case, under a base path, in absolute form. A variant that names another
// resource ("execx", "exec/x") is not one of them.
func pathVariants(path string) []string {
	variants := []string{
		"/portainer" + path,
		"/" + path,
		path + "/",
		path + "%2F",
		path + "/.",
		path + "/x/..",
		path + "?x=1",
		"http://portainer.example" + path,
		strings.ToUpper(path),
	}

	for i := 1; i < len(path); i++ {
		head, tail := path[:i], path[i:]

		if path[i] == '/' {
			variants = append(variants,
				head+"/"+tail,
				head+"/."+tail,
				head+"/x/.."+tail,
				head+"%2F"+tail[1:],
				head+"%2f"+tail[1:],
				head+`\`+tail[1:],
				head+"%5C"+tail[1:],
			)

			continue
		}

		if path[i-1] == '/' {
			segment, rest, _ := strings.Cut(tail, "/")
			if rest != "" {
				rest = "/" + rest
			}

			last := len(segment) - 1

			variants = append(variants,
				head+fmt.Sprintf("%%%02X", segment[0])+segment[1:]+rest,
				head+segment[:last]+fmt.Sprintf("%%%02x", segment[last])+rest,
				head+strings.ToUpper(segment)+rest,
			)
		}
	}

	return variants
}
