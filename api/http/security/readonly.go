package security

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Why a request is refused for a read-only API key.
var (
	ErrReadOnlyMethod     = errors.New("a read-only API key may only make GET and HEAD requests")
	ErrReadOnlyUpgrade    = errors.New("a read-only API key may not open a session (connection upgrade)")
	ErrReadOnlySession    = errors.New("a read-only API key may not open a console, exec, attach or port-forward session")
	ErrReadOnlyCredential = errors.New("a read-only API key may not obtain a credential")
	ErrReadOnlyWrites     = errors.New("a read-only API key may not call this route: it changes stored configuration although it is a GET")
	ErrReadOnlyRelay      = errors.New("a read-only API key may not send requests to workloads through the Kubernetes proxy subresource")
)

// mcpEndpointPath is the one route a read-only key may POST to: the MCP
// endpoint carries every request as a POST, and each API operation it runs
// passes the bouncer again with the same key.
const mcpEndpointPath = "/api/mcp"

var (
	// The Docker, Kubernetes, Azure and agent APIs of an environment.
	environmentProxyPath = regexp.MustCompile(`^/api/endpoints/[^/]+/(docker|kubernetes|azure|agent)(/.*)?$`)

	// GET routes of Portainer's own API that are not reads.
	kubernetesConfigPath     = regexp.MustCompile(`^/api/kubernetes/config/?$`)
	websocketPath            = regexp.MustCompile(`^/api/websocket(/.*)?$`)
	ingressControllersPath   = regexp.MustCompile(`^/api/kubernetes/[^/]+/(namespaces/[^/]+/)?ingresscontrollers/?$`)
	kubernetesSessionSuffix  = []string{"exec", "attach", "portforward"}
	kubernetesRelayResources = []string{"pods", "services", "nodes"}
)

// CheckReadOnlyRequest reports why a request may not be made with a read-only
// API key, or nil when it may.
//
// The HTTP method is not enough to tell a read: some GET routes hand out a
// credential (the kubeconfig carries a token that is accepted for every
// method), some open a session (console, exec, attach, port-forward: all GET
// with a connection upgrade), some relay the request to a workload, and a few
// change stored configuration. They are refused here by path, and a test
// walks every GET route of the API specification so that a new one has to be
// classified.
func CheckReadOnlyRequest(r *http.Request) error {
	path := apiPath(r)

	if r.Method == http.MethodPost && path == mcpEndpointPath {
		return nil
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return ErrReadOnlyMethod
	}

	// A connection upgrade turns the request into a two-way session,
	// whatever the route: exec and attach of the Docker and Kubernetes APIs.
	if r.Header.Get("Upgrade") != "" || headerHasToken(r.Header, "Connection", "upgrade") {
		return ErrReadOnlyUpgrade
	}

	switch {
	case kubernetesConfigPath.MatchString(path):
		return ErrReadOnlyCredential
	case websocketPath.MatchString(path):
		return ErrReadOnlySession
	case ingressControllersPath.MatchString(path):
		return ErrReadOnlyWrites
	}

	if match := environmentProxyPath.FindStringSubmatch(path); match != nil {
		segments := strings.Split(strings.Trim(match[2], "/"), "/")
		last := segments[len(segments)-1]

		switch match[1] {
		case "docker":
			// The websocket form of attach.
			if last == "ws" && slices.Contains(segments, "attach") {
				return ErrReadOnlySession
			}
		case "kubernetes":
			if slices.Contains(kubernetesSessionSuffix, last) {
				return ErrReadOnlySession
			}

			for i := 2; i < len(segments); i++ {
				if segments[i] == "proxy" && slices.Contains(kubernetesRelayResources, segments[i-2]) {
					return ErrReadOnlyRelay
				}
			}
		}
	}

	return nil
}

// apiPath is the path of the request as the client sent it, decoded, from
// "/api" on. The bouncer runs behind routers that strip prefixes from
// URL.Path, and the server can be published under a base path.
func apiPath(r *http.Request) string {
	raw := r.RequestURI
	if raw == "" {
		raw = r.URL.EscapedPath()
	}

	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}

	path, err := url.PathUnescape(raw)
	if err != nil {
		path = raw
	}

	if i := strings.Index(path, "/api/"); i > 0 {
		path = path[i:]
	}

	return strings.ToLower(path)
}

func headerHasToken(header http.Header, name, token string) bool {
	for _, value := range header.Values(name) {
		for part := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}

	return false
}
