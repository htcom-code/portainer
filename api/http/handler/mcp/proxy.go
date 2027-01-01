package mcp

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/portainer/portainer/api/http/inprocess"

	"github.com/segmentio/encoding/json"
)

const (
	dockerProxyToolName     = "docker_proxy"
	kubernetesProxyToolName = "kubernetes_proxy"

	// maxErrorBody bounds the body of a failed response in a tool error, in
	// characters: the response cap does not apply to errors.
	maxErrorBody = 2000
)

// blockedHeaders may not be set by a caller. The first three carry
// credentials and Host is a routing override; none has a use against the
// Docker or Kubernetes API through Portainer.
var blockedHeaders = map[string]bool{"x-api-key": true, "authorization": true, "cookie": true, "host": true}

var errReadOnlyProxy = errors.New("only GET requests are allowed in read-only mode")

const proxyBodyDescription = "Request body for POST/PUT/PATCH: pass the JSON object directly, or a raw " +
	"string forwarded as-is. Content-Type defaults to application/json when a " +
	"body is sent without one; set `headers` to override (e.g. merge-patch)."

const (
	bodyBase64Description = "Binary request body, base64-encoded, instead of `body`. Set its media type in `headers`."

	filesDescription = "Files to send as a tar archive, instead of `body`: to copy files into a container " +
		"(PUT /containers/{id}/archive with query_params {\"path\": \"/target/dir\"}) or as a build context (POST /build)."

	responseFormatDescription = "How to return the response. `text` (default), `base64` for binary data, or `files` to read the files " +
		"of a tar archive, such as the response of GET /containers/{id}/archive, as a JSON list."
)

func proxyInputSchema(protected bool) json.RawMessage {
	return mustJSON(map[string]any{
		"type": "object",
		"properties": map[string]any{
			"environment_id": map[string]any{"type": "integer", "description": "Portainer environment ID"},
			"path":           map[string]any{"type": "string", "description": "API path with leading slash, e.g. /containers/json or /api/v1/pods"},
			"method":         map[string]any{"type": "string", "description": "HTTP method", "default": http.MethodGet},
			"query_params":   map[string]any{"type": "object", "description": "Query parameters", "additionalProperties": true},
			"headers":        map[string]any{"type": "object", "description": "Extra request headers", "additionalProperties": true},
			"body":           map[string]any{"description": proxyBodyDescription},
			"body_base64":    map[string]any{"type": "string", "description": bodyBase64Description},
			"files": map[string]any{
				"type":        "array",
				"description": filesDescription,
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path":           map[string]any{"type": "string", "description": "Path in the archive, e.g. app/config.yml"},
						"content":        map[string]any{"type": "string", "description": "Content, as text"},
						"content_base64": map[string]any{"type": "string", "description": "Content, base64-encoded"},
						"mode":           map[string]any{"type": "string", "description": "Permissions in octal", "default": "0644"},
					},
					"required": []string{"path"},
				},
			},
			"response_format": map[string]any{"type": "string", "enum": responseFormats, "default": formatText, "description": responseFormatDescription},
			selectArgument:    selectSchema(protected),
		},
		"required": []string{"environment_id", "path"},
	})
}

func proxyTools(readOnly, protected bool) []Tool {
	inputSchema := proxyInputSchema(protected)

	return []Tool{
		{
			Name:  dockerProxyToolName,
			Title: "Docker API proxy",
			Description: "Proxy a Docker Engine API request through Portainer for a given environment. " +
				"The `path` is forwarded as-is to the Docker daemon (e.g. /containers/json, " +
				"/images/json, /containers/{id}/json). Pass a JMESPath `select` to project just " +
				"the fields you need — raw Docker payloads are large. " +
				"Container logs: /containers/{id}/logs with query_params stdout=1, stderr=1, tail=200. " +
				"Commands: POST /containers/{id}/exec, then POST /exec/{id}/start. " +
				"File transfer: /containers/{id}/archive with `files` or `response_format`. " +
				"Example for /containers/json: `[].{id:Id,name:Names[0],state:State,image:Image}`.",
			InputSchema: inputSchema,
			// Honest only because read-only mode rejects everything but GET.
			ReadOnly: readOnly,
			proxy:    &proxyTarget{kind: "docker", readOnly: readOnly},
		},
		{
			Name:  kubernetesProxyToolName,
			Title: "Kubernetes API proxy",
			Description: "Proxy a Kubernetes API request through Portainer for a given environment. " +
				"The `path` is forwarded as-is to the K8s API server (e.g. /api/v1/pods, " +
				"/apis/apps/v1/namespaces/default/deployments). K8s payloads are noisy — " +
				"`metadata.managedFields` alone is often 30-70% of an object — so pass a " +
				"JMESPath `select` to project just what you need. Example for /api/v1/pods: " +
				"`items[].{name:metadata.name,ns:metadata.namespace,phase:status.phase,node:spec.nodeName}`.",
			InputSchema: inputSchema,
			ReadOnly:    readOnly,
			proxy:       &proxyTarget{kind: "kubernetes", readOnly: readOnly},
		},
	}
}

// proxyTarget is the Docker or Kubernetes API of an environment, reached
// through Portainer's own environment proxy routes.
type proxyTarget struct {
	kind     string
	readOnly bool
}

type proxyCall struct {
	method string
	path   string
	req    *inprocess.Request
	// secrets is set when the request addresses Kubernetes Secrets: its
	// response is only returned in a form that can be redacted.
	secrets bool
	// format is how the response is returned.
	format string
}

// buildRequest maps the arguments of a proxy call to the request for the
// environment proxy. With protected, the additional protection, responses stay
// in a form that can be redacted, and with hideSecrets as well the requests are
// refused whose response would carry secret values in another form.
func (p *proxyTarget) buildRequest(arguments map[string]json.RawMessage, protected, hideSecrets bool) (*proxyCall, error) {
	var environmentID int
	if err := json.Unmarshal(arguments["environment_id"], &environmentID); err != nil || isAbsent(arguments["environment_id"]) {
		return nil, errors.New("environment_id must be an integer")
	}

	path, err := decodeProxyPath(scalarText(arguments["path"]))
	if err != nil {
		return nil, err
	}

	method := http.MethodGet
	if !isAbsent(arguments["method"]) {
		method = strings.ToUpper(scalarText(arguments["method"]))
	}

	if p.readOnly && method != http.MethodGet {
		return nil, errReadOnlyProxy
	}

	query, err := coerceParamMap(arguments["query_params"])
	if err != nil {
		return nil, fmt.Errorf("query_params: %w", err)
	}

	headers, err := coerceParamMap(arguments["headers"])
	if err != nil {
		return nil, fmt.Errorf("headers: %w", err)
	}

	body, contentType, err := proxyBody(arguments)
	if err != nil {
		return nil, err
	}

	format, err := responseFormat(arguments["response_format"])
	if err != nil {
		return nil, err
	}

	req := &inprocess.Request{
		Method: method,
		// Encoded again in the one canonical way, from the form that was checked.
		Path:   (&url.URL{Path: "/endpoints/" + strconv.Itoa(environmentID) + "/" + p.kind + path}).EscapedPath(),
		Query:  url.Values{},
		Header: http.Header{},
		Body:   body,
		// The beginning of a long log is of use; of a document it is not.
		AllowPartial: true,
	}

	for key, value := range query {
		req.Query.Set(key, value)
	}

	for key, value := range headers {
		if blockedHeaders[strings.ToLower(key)] {
			return nil, fmt.Errorf("header %q is not allowed", key)
		}

		req.Header.Set(key, value)
	}

	// Docker refuses a body without a media type rather than assuming JSON.
	if len(body) > 0 && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", contentType)
	}

	call := &proxyCall{method: method, path: path, req: req, format: format}

	if !protected {
		return call, nil
	}

	if p.kind == "kubernetes" {
		err = restrictKubernetesRequest(call, hideSecrets)
	} else if hideSecrets {
		err = restrictDockerRequest(call)
	}

	if err != nil {
		return nil, err
	}

	return call, nil
}

var (
	errKubernetesAccept = errors.New("header \"Accept\" is not allowed with the additional protection: the Kubernetes API is always asked for JSON")
	errKubernetesWatch  = errors.New("watch requests are not available with the additional protection; list the resources instead")
)

// howToExpose ends the refusals that only apply while secret values are
// hidden: it names the setting, which is not the caller's to change.
const howToExpose = ". A Portainer administrator can lift this by turning off ExtraProtection or enabling ExposeSecretValues in the MCP settings"

// restrictKubernetesRequest keeps the response of the Kubernetes API in the
// one form that redaction understands: a single JSON document. The API would
// otherwise return a Secret as YAML or protobuf on request, or as a stream of
// watch events, and none of those can be redacted here. Endpoints that only
// produce text, such as pod logs, ignore the Accept header and keep working.
func restrictKubernetesRequest(call *proxyCall, hideSecrets bool) error {
	if call.req.Header.Get("Accept") != "" {
		return errKubernetesAccept
	}

	call.req.Header.Set("Accept", jsonMediaType)

	// The path starts with a slash: /api/v1/... or /apis/<group>/<version>/...
	segments := strings.Split(strings.ToLower(call.path), "/")

	// The deprecated watch paths: /api/v1/watch/... and /apis/<g>/<v>/watch/...
	legacyWatch := (len(segments) > 3 && segments[1] == "api" && segments[3] == "watch") ||
		(len(segments) > 4 && segments[1] == "apis" && segments[4] == "watch")

	if watch := strings.ToLower(call.req.Query.Get("watch")); (watch != "" && watch != "false" && watch != "0") || legacyWatch {
		return errKubernetesWatch
	}

	call.secrets = slices.Contains(segments, "secrets")

	// The proxy subresource of a pod, service or node relays the request to
	// that workload or kubelet, whose answer is whatever it likes to send:
	// its environment, for instance.
	if hideSecrets {
		for i := 2; i < len(segments); i++ {
			if segments[i] == "proxy" && slices.Contains([]string{"pods", "services", "nodes"}, segments[i-2]) {
				return errors.New("requests to the proxy subresource of pods, services and nodes are not available while secret values are hidden: the response of a workload cannot be redacted" + howToExpose)
			}
		}
	}

	return nil
}

// psArgsWithoutEnvironment are the ps arguments accepted for the process list
// of a container while secret values are hidden. ps prints the environment of
// every process on request ("e", "eww", "-E", "-o ...", in any combination),
// so anything that is not known to be harmless is refused.
var psArgsWithoutEnvironment = []string{"aux", "ax", "-ef", "-A"}

// restrictDockerRequest refuses the Docker API requests whose response
// carries secret values in a form that cannot be redacted: the environment of
// processes, files of a container, and the swarm unlock key. It applies with
// the additional protection while secret values are hidden. Sending files into
// a container reveals nothing and is not refused. The path may start with an API version.
func restrictDockerRequest(call *proxyCall) error {
	segments := strings.Split(strings.Trim(call.path, "/"), "/")
	if len(segments) > 0 && isDockerAPIVersion(segments[0]) {
		segments = segments[1:]
	}

	// The container is named by everything between "containers" and the last
	// segment: a name can contain slashes (legacy links: /parent/alias), so
	// the operation is told by the last segment and not by its position.
	underContainers := len(segments) >= 3 && segments[0] == "containers"
	last := segments[len(segments)-1]

	switch {
	case underContainers && last == "top":
		// The arguments go to ps as they are.
		for key, values := range call.req.Query {
			if strings.ToLower(key) != "ps_args" {
				continue
			}

			for _, value := range values {
				if !slices.Contains(psArgsWithoutEnvironment, strings.TrimSpace(value)) {
					return fmt.Errorf("ps_args %q is not available while secret values are hidden, because ps can print the environment of processes; leave it out or use one of: %s%s", value, strings.Join(psArgsWithoutEnvironment, ", "), howToExpose)
				}
			}
		}
	case underContainers && ((last == "archive" && call.method != http.MethodPut) || last == "export"):
		return errors.New("the files of a container are not available while secret values are hidden: they include the environment of its processes (/proc/*/environ)" + howToExpose)
	case len(segments) >= 2 && segments[0] == "swarm" && last == "unlockkey":
		return errors.New("the swarm unlock key is not available while secret values are hidden" + howToExpose)
	}

	return nil
}

func isDockerAPIVersion(segment string) bool {
	if len(segment) < 2 || segment[0] != 'v' {
		return false
	}

	for _, r := range segment[1:] {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}

	return true
}

// decodeProxyPath returns the path as the router and the upstream API will
// see it: percent-decoded once. Every check is made on that form, so that an
// encoded character cannot hide a segment from a check (%77atch, %2e%2e). A
// path that does not decode, or that still holds a "%" afterwards, is
// refused: a second decoding further down would change it again.
func decodeProxyPath(path string) (string, error) {
	if !strings.HasPrefix(path, "/") {
		return "", errors.New("path must start with a leading slash")
	}

	if strings.ContainsAny(path, "?#") {
		return "", errors.New("path must not contain '?' or '#'; use `query_params` for query strings")
	}

	decoded, err := url.PathUnescape(path)
	if err != nil {
		return "", fmt.Errorf("path has an invalid percent-encoding: %w", err)
	}

	if strings.Contains(decoded, "%") {
		return "", errors.New("path must not contain an encoded '%'")
	}

	if strings.ContainsAny(decoded, "?#") {
		return "", errors.New("path must not contain an encoded '?' or '#'; use `query_params` for query strings")
	}

	for _, r := range decoded {
		if unicode.IsControl(r) {
			return "", errors.New("path must not contain control characters")
		}
	}

	segments := strings.Split(decoded, "/")
	if slices.Contains(segments, "..") || slices.Contains(segments, ".") {
		return "", errors.New("path must not contain '.' or '..' segments")
	}

	return decoded, nil
}

// coerceParamMap accepts query parameters or headers as a JSON object, or as
// a string that holds one, which is how some clients send object arguments.
// Values become their wire form: strings as they are, anything else as JSON
// text, so that a nested object turns into the JSON string that the Docker
// `filters` parameter expects. Null values are dropped.
func coerceParamMap(value json.RawMessage) (map[string]string, error) {
	if isAbsent(value) {
		return nil, nil
	}

	var encoded string
	if err := json.Unmarshal(value, &encoded); err == nil {
		value = json.RawMessage(encoded)
	}

	var object map[string]json.RawMessage
	if err := json.Unmarshal(value, &object); err != nil {
		return nil, fmt.Errorf("expected a JSON object: %w", err)
	}

	out := make(map[string]string, len(object))

	for key, item := range object {
		if !isAbsent(item) {
			out[key] = scalarText(item)
		}
	}

	return out, nil
}

// coerceProxyBody returns the request body as it goes on the wire. An object
// or array is forwarded as JSON and a string verbatim, except for the one
// shape that is never meant: a string holding a JSON string that itself holds
// an object or array, that is a payload encoded twice, which Docker rejects
// with an opaque unmarshalling error.
func coerceProxyBody(value json.RawMessage) ([]byte, error) {
	if isAbsent(value) {
		return nil, nil
	}

	value = bytes.TrimSpace(value)

	switch value[0] {
	case '{', '[':
		return value, nil
	case '"':
	default:
		return nil, errors.New("body must be a string or a JSON object or array")
	}

	var text string
	if err := json.Unmarshal(value, &text); err != nil {
		return nil, fmt.Errorf("body: %w", err)
	}

	var inner string
	if err := json.Unmarshal([]byte(text), &inner); err == nil {
		trimmed := strings.TrimSpace(inner)
		if json.Valid([]byte(trimmed)) && trimmed != "" && (trimmed[0] == '{' || trimmed[0] == '[') {
			return nil, errors.New("body is a JSON-encoded string containing JSON (encoded twice); send the object itself, or a string encoded once")
		}
	}

	return []byte(text), nil
}

func mustJSON(value any) json.RawMessage {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}

	return encoded
}
