package security

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Why a request is refused for a read-only API key, or for a user with the read-only role.
var (
	ErrReadOnlyMethod     = errors.New("read-only access is limited to GET and HEAD requests")
	ErrReadOnlyUpgrade    = errors.New("read-only access does not allow to open a session (connection upgrade)")
	ErrReadOnlySession    = errors.New("read-only access does not allow to open a console, exec, attach or port-forward session")
	ErrReadOnlyCredential = errors.New("read-only access does not allow to obtain a credential")
	ErrReadOnlyWrites     = errors.New("read-only access does not allow this route: it changes stored configuration although it is a GET")
	ErrReadOnlyRelay      = errors.New("read-only access does not allow requests to be relayed to another service: the Kubernetes proxy subresource and the GitLab proxy")
	ErrReadOnlyPath       = errors.New("read-only access is limited to a plain request path below /api/: no encoded slashes or dots, no empty or dot segments")
	ErrReadOnlyContent    = errors.New("the read-only role does not allow to read Kubernetes secrets and the contents of containers, images and volumes")
)

// mcpEndpointPath is the one route a read-only key may POST to: the MCP
// endpoint carries every request as a POST, and each API operation it runs
// passes the bouncer again with the same key.
const mcpEndpointPath = "/api/mcp"

const (
	apiPathPrefix = "/api/"

	// Prefixes as the routers match them: as plain string prefixes, so that
	// "/api/kubernetes/configx" and "/api/kubernetes/config/x" reach the same
	// handler as "/api/kubernetes/config".
	kubernetesConfigPrefix = "/api/kubernetes/config"
	websocketPrefix        = "/api/websocket"
	// Sends the request to the host that the X-Gitlab-Domain header names.
	gitlabProxyPrefix = "/api/registries/proxies/gitlab"

	// The top-level handler sends a path that contains this to the Helm
	// handler of Portainer, before it considers the proxies.
	helmPathMarker = "/kubernetes/helm"
)

// The top-level handler sends a path below "/api/endpoints" to the proxies
// when it contains one of these, wherever it is.
var proxyPathMarkers = []string{"/docker/", "/kubernetes/", "/azure/", "/agent/"}

var (
	// The Docker, Kubernetes, Azure and agent APIs of an environment, as the
	// proxy router matches them: by prefix, without a boundary after it.
	environmentProxyPath = regexp.MustCompile(`^/api/endpoints/[^/]+/(azure|docker|kubernetes|agent/docker|agent/kubernetes|agent/host)(.*)$`)

	// GET routes of Portainer's own API that change stored configuration.
	ingressControllersPath = regexp.MustCompile(`^/api/kubernetes/[^/]+/(namespaces/[^/]+/)?ingresscontrollers/?$`)

	// The secrets with which the calls to the webhook of a stack, and those of a
	// notification webhook, are signed.
	webhookSecretPath = regexp.MustCompile(`^/api/(stacks/[^/]+/webhook_secret|notifications/webhooks/[^/]+/secret)/?$`)

	// Secrets in Portainer's own API. How many there are is not secret.
	kubernetesSecretsPath = regexp.MustCompile(`^/api/kubernetes/[^/]+/(namespaces/[^/]+/)?secrets(/.*)?$`)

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
// change stored configuration. They are refused here by path. The rules
// follow the routers: a prefix route is refused as a prefix, and a path that
// the routers and this check could read differently is refused as it is. A
// test walks every registered route that accepts GET, so that a new one has
// to be classified.
func CheckReadOnlyRequest(r *http.Request) error {
	path, err := apiPath(r)
	if err != nil {
		return err
	}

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

	// The routers match case-sensitively. Comparing in lower case can only
	// refuse more than they route.
	lower := strings.ToLower(path)

	switch {
	case strings.HasPrefix(lower, kubernetesConfigPrefix), webhookSecretPath.MatchString(lower):
		return ErrReadOnlyCredential
	case strings.HasPrefix(lower, websocketPrefix):
		return ErrReadOnlySession
	case strings.HasPrefix(lower, gitlabProxyPrefix):
		return ErrReadOnlyRelay
	case ingressControllersPath.MatchString(lower):
		return ErrReadOnlyWrites
	}

	// Compared as the top-level handler does, in the case of the request:
	// only then is it certain that the request does not reach a proxy.
	if strings.Contains(path, helmPathMarker) || !containsAny(path, proxyPathMarkers) {
		return nil
	}

	match := environmentProxyPath.FindStringSubmatch(lower)
	if match == nil {
		return nil
	}

	api, rest := match[1], match[2]

	// "/endpoints/1/dockerx/..." is matched by the router of the proxies,
	// and what the API behind it receives is not what the path says.
	if rest != "" && !strings.HasPrefix(rest, "/") {
		return ErrReadOnlyPath
	}

	segments := strings.Split(strings.Trim(rest, "/"), "/")
	last := segments[len(segments)-1]

	switch api {
	case "docker", "agent/docker":
		// The websocket form of attach.
		if last == "ws" && slices.Contains(segments, "attach") {
			return ErrReadOnlySession
		}
	case "kubernetes", "agent/kubernetes":
		if slices.Contains(kubernetesSessionSuffix, last) {
			return ErrReadOnlySession
		}

		for i := 2; i < len(segments); i++ {
			if segments[i] == "proxy" && slices.Contains(kubernetesRelayResources, segments[i-2]) {
				return ErrReadOnlyRelay
			}
		}
	case "azure", "agent/host":
		// Reads of the Azure API, and of the host information of an agent:
		// what is left of "/agent/host" is sent to the agent as "/host/...".
		// Neither has a GET that writes, mints a credential or opens a
		// session without a connection upgrade.
	}

	return nil
}

// CheckReadOnlyRole reports why a user with the read-only role for the environment of the
// request may not make it, or nil when they may.
//
// It is stricter than CheckReadOnlyRequest: an API key is limited by its owner, who may
// see these contents, while the role is for users who are to look at the state only.
func CheckReadOnlyRole(r *http.Request) error {
	if err := CheckReadOnlyRequest(r); err != nil {
		return err
	}

	path, err := apiPath(r)
	if err != nil {
		return err
	}

	path = strings.ToLower(path)

	if kubernetesSecretsPath.MatchString(path) && !strings.HasSuffix(strings.TrimSuffix(path, "/"), "/secrets/count") {
		return ErrReadOnlyContent
	}

	match := environmentProxyPath.FindStringSubmatch(path)
	if match == nil {
		return nil
	}

	segments := strings.Split(strings.Trim(match[2], "/"), "/")
	last := segments[len(segments)-1]

	switch match[1] {
	case "docker", "agent/docker":
		if (last == "archive" || last == "export") && slices.Contains(segments, "containers") ||
			last == "get" && (slices.Contains(segments, "images") || slices.Contains(segments, "browse")) {
			return ErrReadOnlyContent
		}
	case "kubernetes", "agent/kubernetes":
		// Helm keeps its releases, with the values they were installed with, in secrets.
		if segments[0] == "helm" || slices.Contains(segments, "secrets") {
			return ErrReadOnlyContent
		}
	}

	return nil
}

// apiPath is the path of the request as the routers match it: the path the
// server parsed from the request line, before any router stripped a prefix
// from URL.Path.
//
// A request whose path could be read in two ways is refused: one that is not
// below "/api/", one whose URL.Path is no longer the end of the path that was
// sent, and one that is not in plain form (an encoded slash, backslash or
// dot, or any other encoding that is not the canonical one, an empty segment
// or a dot segment). The routers match the decoded path, but the Docker or
// Kubernetes API behind a proxy may receive the encoded one.
func apiPath(r *http.Request) (string, error) {
	if r.RequestURI == "" {
		return "", ErrReadOnlyPath
	}

	// The server derives URL.Path from the request line in the same way.
	u, err := url.ParseRequestURI(r.RequestURI)
	if err != nil {
		return "", ErrReadOnlyPath
	}

	path := u.Path

	if !strings.HasPrefix(path, apiPathPrefix) {
		return "", ErrReadOnlyPath
	}

	if r.URL == nil || !strings.HasSuffix(path, r.URL.Path) {
		return "", ErrReadOnlyPath
	}

	// RawPath is only set when the path was not sent in its canonical
	// encoding, "%2F" for a slash for example.
	if u.RawPath != "" || r.URL.RawPath != "" || strings.Contains(path, `\`) {
		return "", ErrReadOnlyPath
	}

	for segment := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if segment == "." || segment == ".." {
			return "", ErrReadOnlyPath
		}
	}

	if strings.Contains(path, "//") {
		return "", ErrReadOnlyPath
	}

	return path, nil
}

func containsAny(s string, parts []string) bool {
	return slices.ContainsFunc(parts, func(part string) bool { return strings.Contains(s, part) })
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
