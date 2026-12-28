package http

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
)

// TestReadOnlyRole_everyRegisteredWriteRouteIsClassified lists the routes that change
// something and that a user who is no administrator may call. The read-only role is
// enforced where a handler authorizes the user on an environment, so that somebody has to
// say of a new route where that happens, or why the route needs no such check.
func TestReadOnlyRole_everyRegisteredWriteRouteIsClassified(t *testing.T) {
	h := newRouteWalkHandler(t)

	seen := map[string]bool{}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		for _, route := range walkRoutes(t, h, method) {
			for _, mount := range mountPoints {
				path := route.sample
				if route.prefix {
					path += "/x"
				}

				result := send(t, h, method, mount+path)
				if !result.reachedBouncer() || result.access == accessPublic || result.access == "admin" {
					continue
				}

				if result.route == route.template || route.parent != "" && result.route == route.parent && routes(route.router, method, path, route.template) {
					seen[method+" "+mount+route.template] = true
				}
			}
		}
	}

	var unclassified []string
	used := map[string]bool{}

	for key := range seen {
		_, path, _ := strings.Cut(key, " ")

		classified := false
		for prefix := range roleWriteRoutes {
			if strings.HasPrefix(path, prefix) {
				used[prefix], classified = true, true
			}
		}

		if !classified {
			unclassified = append(unclassified, key)
		}
	}

	sort.Strings(unclassified)
	assert.Emptyf(t, unclassified, "write routes without a classification in roleWriteRoutes:\n%s", strings.Join(unclassified, "\n"))

	for key := range roleWriteRoutes {
		assert.Truef(t, used[key], "%s is classified but no longer registered", key)
	}
}

func routes(router *mux.Router, method, path, template string) bool {
	var match mux.RouteMatch
	if !router.Match(httptest.NewRequest(method, path, nil), &match) || match.Route == nil {
		return false
	}

	matched, _ := match.Route.GetPathTemplate()

	return matched == template
}

// roleWriteRoutes says, by the path below which they are, why the read-only role cannot
// be passed by on the write routes.
var roleWriteRoutes = map[string]string{
	// The routers of an environment, in front of every route.
	"/api/docker/{id}/":                   "CheckEndpointAuthorization",
	"/api/kubernetes/{id}/":               "CheckEndpointAuthorization",
	"/api/endpoints/{id}/kubernetes/helm": "CheckEndpointAuthorization",

	// The handlers of these authorize the user on the environment.
	"/api/endpoints/{id}/": "AuthorizedEndpointOperation",
	"/api/stacks/":         "AuthorizedEndpointOperation",
	"/api/websocket/":      "AuthorizedEndpointOperation",

	"/api/resource_controls/{id}": "checkReadOnlyRole",

	// Only for administrators, checked behind the bouncer.
	"/api/backup":   "administrators",
	"/api/webhooks": "administrators",

	// Nothing of an environment changes.
	"/api/custom_templates/":   "templates of the user",
	"/api/gitops/sources":      "sources of the user",
	"/api/gitops/workflows":    "only GET is routed further",
	"/api/gitops/repo/":        "reads a repository",
	"/api/oauth/":              "MCP clients of the user",
	"/api/team_memberships":    "teams that the user leads",
	"/api/templates/{id}/file": "reads a template",
	"/api/users/{id}":          "the account of the user",
}
