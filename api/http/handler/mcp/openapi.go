package mcp

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/segmentio/encoding/json"
	"go.yaml.in/yaml/v3"
)

const (
	selectArgument = "select"
	bodyArgument   = "body"

	jsonMediaType      = "application/json"
	multipartMediaType = "multipart/form-data"

	schemaRefPrefix = "#/components/schemas/"
	defsRefPrefix   = "#/$defs/"

	maxToolNameLength = 56

	base64Suffix   = "_base64"
	filenameSuffix = "_filename"
)

// Operations that do not become tools. Everything portainer-mcp offers and
// this edition has becomes one, unless the additional protection is on: a test
// compares the two lists. What is left out besides has its reason here.
var (
	// websocket: a tool call cannot carry a connection that is upgraded to
	// another protocol; a command runs through the exec operations of Docker.
	// edge_agent: the callbacks that only an Edge agent can make.
	// mcp_oauth: the consent and connected-application routes of the OAuth
	// authorization server of this endpoint. A caller of the endpoint must not
	// approve its own authorization request or manage grants.
	excludedTags = []string{"websocket", "edge_agent", "mcp_oauth"}

	// Not offered by portainer-mcp either.
	excludedOperationIDs = []string{
		// The superseded twin of UpdateKubernetesNamespace, which takes the
		// namespace from the body.
		"UpdateKubernetesNamespaceDeprecated",
		// Sends a browser to the identity provider.
		"OAuthLogin",
		// Restarts the server that would have to answer.
		"systemUpgrade",
		// Returns a kubeconfig with a token that is accepted by the Kubernetes
		// proxy route for every method and does not expire by default;
		// kubernetes_proxy gives the same access with the caller's own key.
		"GetKubernetesConfig",
		// Returns what the calls to a stack webhook are signed with.
		"StackWebhookSecret",
		// Return what the calls of a notification webhook are signed with.
		"NotificationWebhookSecret",
		"NotificationWebhookSecretRenew",
		// Need that secret in a header; the same events have tools of their own.
		"NotificationWebhookEventsList",
		"NotificationWebhookEventInspect",
	}

	// With the additional protection, the tools below are withheld as well.

	// auth: the login flow sets cookies and revokes tokens.
	// useractivity: the audit records.
	// backup: everything the instance knows, in one file.
	protectedTags = []string{"auth", "useractivity", "backup"}

	// Operations that return, mint or set a credential, or that exist for
	// callers without one.
	credentialOperationIDs = []string{
		// Mints an API key.
		"UserGenerateAPIKey",
		// Set a password, which is a way into the UI and the whole API;
		// creating a user also chooses its role.
		"UserUpdatePassword",
		"UserCreate",
		// Creates the first administrator; public, guarded by the setup token.
		"UserAdminInit",
		// Mints the key that edge agents use to register themselves; public.
		"EndpointCreateGlobalKey",
		// Set the password of the mail server, and where events and the saved
		// password are sent to.
		"NotificationSettingsUpdate",
		// Contains the addresses of the webhooks. For Slack and Teams, who knows the address
		// can post.
		"NotificationSettingsInspect",
		"NotificationEmailTest",
		"NotificationWebhookTest",
		// Public routes that act on a secret token in the URL, for CI systems.
		"WebhookInvoke",
		"WebhookExecute",
	}

	// portainerMCPNames are the names under which portainer-mcp offers
	// operations that are named otherwise in this edition's specification, so
	// that instructions and permissions written for it keep working. An
	// operation without an ID is listed by its method and path.
	portainerMCPNames = map[string]string{
		"BackupS3Execute":                           "BackupToS3",
		"BackupS3Restore":                           "RestoreFromS3",
		"BackupS3SettingsInspect":                   "BackupSettingsFetch",
		"BackupS3SettingsUpdate":                    "UpdateS3Settings",
		"BackupS3Status":                            "BackupStatusFetch",
		"GetAllKubernetesApplicationsCount":         "getAllKubernetesApplicationsCount",
		"WebhookInvoke":                             "StacksWebhookInvoke",
		"ActivityLogsList":                          "LogsList",
		"ActivityLogsCSV":                           "LogsCSV",
		"POST /endpoints/{id}/docker/v2/browse/put": "EndpointDockerBrowsePut",
	}

	// The stack handlers need the stack's environment in the query although
	// the specification documents it as optional; a required argument is
	// enforced before the call instead of failing in the handler.
	requiredEndpointIDOperations = []string{"StackGitRedeploy", "StackUpdateGit", "StackUpdate"}
)

const endpointIDDescription = "Environment (endpoint) identifier of the stack. Must be the stack's own " +
	"EndpointId, from StackInspect or StackList. Do not pass a different " +
	"value: Portainer 2.45.4 and later return 403, and older servers move " +
	"the stack to it."

var httpMethods = []string{"get", "head", "post", "put", "patch", "delete"}

// endpointSettingsFields are the settings of the MCP endpoint itself. Its
// callers never change them: they are what an administrator allows the callers
// to do. portainer-mcp keeps its own settings out of reach as well.
var endpointSettingsFields = []string{"EnableMCPServer", "MCPSettings"}

// RefusedSettingsFields are the fields of the settings update that a caller of
// the MCP endpoint may not change, without and with the additional protection.
// The settings handler refuses them, and they are not offered as arguments.
func RefusedSettingsFields(restricted bool) []string {
	if restricted {
		return ProtectedSettingsFields
	}

	return endpointSettingsFields
}

// hiddenBodyProperties returns the body fields of an operation that are not
// offered as arguments, because its handler refuses them.
func hiddenBodyProperties(operationID string, protected bool) []string {
	switch {
	case operationID == "SettingsUpdate":
		return RefusedSettingsFields(protected)
	case operationID == "UserUpdate" && protected:
		// What is left of the user update is the name and the preferences.
		return []string{"Password", "NewPassword", "Role"}
	}

	return nil
}

// ProtectedSettingsFields are the fields that the additional protection keeps
// from the callers of the MCP endpoint: everything by which one could gain
// access it does not have, or weaken a protection of the instance. A test of
// the settings handler fails when the payload gains a field that is in neither
// this list nor its list of harmless fields.
var ProtectedSettingsFields = []string{
	// The MCP endpoint itself.
	"EnableMCPServer",
	"MCPSettings",
	// Who can authenticate, how, and for how long.
	"AuthenticationMethod",
	"InternalAuthSettings",
	"InternalAuthPolicy",
	"LDAPSettings",
	"OAuthSettings",
	"OAuthProviders",
	"UserSessionTimeout",
	"KubeconfigExpiry",
	"ForceSecureCookies",
	// The address users reach Portainer at: it scopes the session and login
	// cookies and is where an identity provider is asked to send users back
	// after a logout. A wrong value signs out everyone who comes through it,
	// and a chosen one sends them elsewhere.
	"PublicURL",
	// The image an administrator's kubectl shell runs: whoever chooses it
	// runs code with that administrator's access to the cluster.
	"KubectlShellImage",
	// Where the application templates and Helm charts offered to users come
	// from: whoever chooses the source chooses what they deploy.
	"TemplatesURL",
	"HelmRepositoryURL",
	// Admission of edge agents: trusting on first connect admits any agent
	// without approval, the edge ID check ties an agent to its environment,
	// the URL is where agents are told to connect, and the feature switch
	// opens the edge enrolment routes.
	"TrustOnFirstConnect",
	"EnforceEdgeID",
	"EdgePortainerURL",
	"EnableEdgeComputeFeatures",
	// The record of what was done: for how long, and in what detail.
	"AuditLogRetentionDays",
	"RecordActivityValues",
	// From where the webhooks can be called.
	"WebhooksFromPrivateNetworksOnly",
}

// argument is one tool argument and where its value goes in the request.
type argument struct {
	name     string // name in the tool's input schema
	integer  bool   // the specification declares an integer
	wire     string // name on the wire
	in       string // path, query, header, body or form
	file     bool   // a file of a multipart form
	required bool
	explode  bool // query arrays as repeated keys instead of a comma-separated value
}

// operation is an API operation prepared for execution as a tool.
type operation struct {
	id          string
	method      string
	path        string
	description string
	tags        []string
	arguments   []argument
	schema      json.RawMessage
	// jsonBody is set when the operation declares an application/json body.
	jsonBody bool
	// wholeBody is set when the body is not an object with known properties:
	// the "body" argument then is the request body itself.
	wholeBody bool
	// multipart is set when the body is a multipart form.
	multipart bool
}

type specDocument struct {
	Paths      map[string]map[string]yaml.Node `yaml:"paths"`
	Components struct {
		Schemas map[string]any `yaml:"schemas"`
	} `yaml:"components"`
}

type specOperation struct {
	OperationID string   `yaml:"operationId"`
	Summary     string   `yaml:"summary"`
	Description string   `yaml:"description"`
	Tags        []string `yaml:"tags"`
	Deprecated  bool     `yaml:"deprecated"`
	Parameters  []struct {
		Name        string         `yaml:"name"`
		In          string         `yaml:"in"`
		Description string         `yaml:"description"`
		Required    bool           `yaml:"required"`
		Explode     *bool          `yaml:"explode"`
		Schema      map[string]any `yaml:"schema"`
	} `yaml:"parameters"`
	RequestBody struct {
		Content map[string]struct {
			Schema map[string]any `yaml:"schema"`
		} `yaml:"content"`
	} `yaml:"requestBody"`
}

// loadOperations turns an OpenAPI 3 document into the operations that are
// exposed as tools, in a stable order.
func loadOperations(spec []byte, protected bool) ([]operation, error) {
	var doc specDocument
	if err := yaml.Unmarshal(spec, &doc); err != nil {
		return nil, fmt.Errorf("unable to parse the API specification: %w", err)
	}

	if len(doc.Paths) == 0 {
		return nil, errors.New("the API specification has no paths")
	}

	paths := make([]string, 0, len(doc.Paths))
	for path := range doc.Paths {
		paths = append(paths, path)
	}

	sort.Strings(paths)

	var operations []operation

	names := map[string]int{}

	for _, path := range paths {
		for _, method := range httpMethods {
			node, ok := doc.Paths[path][method]
			if !ok {
				continue
			}

			var op specOperation
			if err := node.Decode(&op); err != nil {
				return nil, fmt.Errorf("unable to parse %s %s: %w", method, path, err)
			}

			if isExcluded(&op, protected) {
				continue
			}

			prepared, err := prepareOperation(strings.ToUpper(method), path, &op, doc.Components.Schemas, protected)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", method, path, err)
			}

			// The same derived name twice gets a numeric suffix.
			names[prepared.id]++
			if n := names[prepared.id]; n > 1 {
				prepared.id = fmt.Sprintf("%s_%d", prepared.id, n)
			}

			operations = append(operations, *prepared)
		}
	}

	return operations, nil
}

func isExcluded(op *specOperation, protected bool) bool {
	hasTag := func(tags []string) bool {
		return slices.ContainsFunc(op.Tags, func(tag string) bool { return slices.Contains(tags, tag) })
	}

	if slices.Contains(excludedOperationIDs, op.OperationID) || hasTag(excludedTags) {
		return true
	}

	return protected && (op.Deprecated || slices.Contains(credentialOperationIDs, op.OperationID) || hasTag(protectedTags))
}

var nonNameCharacters = regexp.MustCompile(`[^A-Za-z0-9_]+`)

// toolName is the operation ID, or a name made from the summary for the
// operations that have none.
func toolName(op *specOperation, method, path string) string {
	if name, ok := portainerMCPNames[cmpOr(op.OperationID, method+" "+path)]; ok {
		return name
	}

	name := op.OperationID
	if name == "" {
		name = op.Summary
	}

	if name == "" {
		name = method + " " + path
	}

	name = strings.Trim(nonNameCharacters.ReplaceAllString(name, "_"), "_")
	if len(name) > maxToolNameLength {
		name = strings.TrimRight(name[:maxToolNameLength], "_")
	}

	return name
}

func prepareOperation(method, path string, op *specOperation, schemas map[string]any, protected bool) (*operation, error) {
	prepared := &operation{
		id:          toolName(op, method, path),
		method:      method,
		path:        path,
		description: strings.TrimSpace(strings.ReplaceAll(cmpOr(op.Description, op.Summary), "\t", " ")),
		tags:        op.Tags,
	}

	properties := map[string]any{}
	defs := map[string]any{}

	var required []string

	// Body properties first: a parameter with the name of a body property is
	// the one that gets renamed.
	if body, ok := op.RequestBody.Content[jsonMediaType]; ok {
		prepared.jsonBody = true

		schema := resolveRef(body.Schema, schemas)

		bodyProperties, _ := schema["properties"].(map[string]any)
		if schema["type"] == "object" && len(bodyProperties) > 0 {
			hidden := hiddenBodyProperties(op.OperationID, protected)

			bodyRequired := slices.DeleteFunc(stringSlice(schema["required"]), func(name string) bool { return slices.Contains(hidden, name) })

			for name, property := range bodyProperties {
				if slices.Contains(hidden, name) {
					continue
				}

				properties[name] = convertSchema(property, schemas, defs)
				prepared.arguments = append(prepared.arguments, argument{name: name, wire: name, in: "body", required: slices.Contains(bodyRequired, name)})
			}

			required = append(required, bodyRequired...)
		} else {
			prepared.wholeBody = true
			properties[bodyArgument] = convertSchema(body.Schema, schemas, defs)
			prepared.arguments = append(prepared.arguments, argument{name: bodyArgument, in: "body"})
		}
	} else if form, ok := op.RequestBody.Content[multipartMediaType]; ok {
		prepared.multipart = true

		required = append(required, prepared.addFormArguments(resolveRef(form.Schema, schemas), properties, schemas, defs)...)
	} else if len(op.RequestBody.Content) > 0 {
		return nil, errors.New("unsupported request body media type")
	}

	for _, parameter := range op.Parameters {
		if parameter.In != "path" && parameter.In != "query" && parameter.In != "header" {
			continue
		}

		if parameter.In == "header" && blockedHeaders[strings.ToLower(parameter.Name)] {
			continue
		}

		name := parameter.Name
		if _, taken := properties[name]; taken || name == selectArgument {
			name = parameter.Name + "__" + parameter.In
		}

		schema, _ := convertSchema(parameter.Schema, schemas, defs).(map[string]any)
		if schema == nil {
			schema = map[string]any{}
		}

		isRequired := parameter.Required || parameter.In == "path"
		description := parameter.Description

		if parameter.In == "query" && parameter.Name == "endpointId" && slices.Contains(requiredEndpointIDOperations, op.OperationID) {
			isRequired = true
			description = endpointIDDescription
		}

		if description != "" {
			schema["description"] = description
		}

		properties[name] = schema
		prepared.arguments = append(prepared.arguments, argument{
			name:     name,
			wire:     parameter.Name,
			integer:  parameter.Schema["type"] == "integer",
			in:       parameter.In,
			required: isRequired,
			explode:  parameter.Explode == nil || *parameter.Explode,
		})

		if isRequired {
			required = append(required, name)
		}
	}

	properties[selectArgument] = selectSchema(protected)

	sort.Slice(prepared.arguments, func(i, j int) bool { return prepared.arguments[i].name < prepared.arguments[j].name })

	schema := map[string]any{"type": "object", "properties": properties}

	if len(required) > 0 {
		sort.Strings(required)
		schema["required"] = slices.Compact(required)
	}

	if len(defs) > 0 {
		schema["$defs"] = defs
	}

	encoded, err := json.Marshal(schema)
	if err != nil {
		return nil, err
	}

	prepared.schema = encoded

	return prepared, nil
}

// addFormArguments adds the fields of a multipart form as arguments and returns
// the names of the required ones. A file is given as text, or as base64 in a
// second argument.
func (op *operation) addFormArguments(form, properties, schemas, defs map[string]any) []string {
	fields, _ := form["properties"].(map[string]any)
	formRequired := stringSlice(form["required"])

	var required []string

	for name, field := range fields {
		isRequired := slices.Contains(formRequired, name)
		arg := argument{name: name, wire: name, in: "form", required: isRequired}

		schema, _ := convertSchema(field, schemas, defs).(map[string]any)

		if schema["format"] == "binary" {
			description, _ := schema["description"].(string)
			schema = map[string]any{"type": "string", "description": strings.TrimSpace(description + " Content of the file, as text. For a binary file use " + name + base64Suffix + " instead.")}

			properties[name+base64Suffix] = map[string]any{"type": "string", "description": "Content of the file " + name + ", base64-encoded."}
			properties[name+filenameSuffix] = map[string]any{"type": "string", "description": "Name of the file " + name + ", if it matters."}

			arg.file = true
		} else if isRequired {
			required = append(required, name)
		}

		properties[name] = schema
		op.arguments = append(op.arguments, arg)
	}

	return required
}

func selectSchema(protected bool) map[string]any {
	description := selectDescription
	if protected {
		description += selectSubsetDescription
	}

	return map[string]any{"type": "string", "description": description}
}

func resolveRef(schema map[string]any, schemas map[string]any) map[string]any {
	for range 8 {
		ref, ok := schema["$ref"].(string)
		if !ok {
			return schema
		}

		target, ok := schemas[strings.TrimPrefix(ref, schemaRefPrefix)].(map[string]any)
		if !ok {
			return map[string]any{}
		}

		schema = target
	}

	return schema
}

// convertSchema copies an OpenAPI schema as JSON Schema for a tool: examples
// and vendor extensions are dropped, they only cost tokens, and references to
// components are redirected to $defs, which receives every schema reached.
func convertSchema(node any, schemas map[string]any, defs map[string]any) any {
	switch value := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(value))

		for key, child := range value {
			if key == "example" || strings.HasPrefix(key, "x-") {
				continue
			}

			if ref, ok := child.(string); ok && key == "$ref" && strings.HasPrefix(ref, schemaRefPrefix) {
				name := strings.TrimPrefix(ref, schemaRefPrefix)
				out[key] = defsRefPrefix + name

				if _, done := defs[name]; !done {
					defs[name] = map[string]any{} // reserved first: schemas can refer to themselves
					defs[name] = convertSchema(schemas[name], schemas, defs)
				}

				continue
			}

			out[key] = convertSchema(child, schemas, defs)
		}

		return out
	case []any:
		out := make([]any, len(value))
		for i, child := range value {
			out[i] = convertSchema(child, schemas, defs)
		}

		return out
	default:
		return node
	}
}

func stringSlice(value any) []string {
	items, _ := value.([]any)

	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}

	return out
}

func cmpOr(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}

	return ""
}

func isReadOnlyMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}
