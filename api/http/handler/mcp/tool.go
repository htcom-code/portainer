package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"slices"
	"sync"
	"unicode/utf8"

	"github.com/portainer/portainer/api/docs"
	"github.com/portainer/portainer/api/http/inprocess"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog/log"
	"github.com/segmentio/encoding/json"
)

var selectOnlySchema = mustJSON(map[string]any{
	"type":       "object",
	"properties": map[string]any{selectArgument: map[string]any{"type": "string", "description": selectDescription}},
})

var errNoCaller = errors.New("the tool call is not associated with an authenticated request")

// Tool is an MCP tool backed by one API operation. It carries no SDK type.
type Tool struct {
	Name        string
	Title       string
	Description string
	// InputSchema is the JSON Schema of the arguments. Its type must be
	// "object". When empty the tool takes only the select argument.
	InputSchema json.RawMessage
	// ReadOnly tells clients that the tool does not change anything. Only
	// read-only tools are served in read-only mode.
	ReadOnly bool
	// Tags are the API tags of the operation. A tool without tags belongs to
	// every profile.
	Tags []string
	// Request maps the arguments of a call to the API operation to execute.
	// The credential and the caller's address are filled in by the handler.
	Request func(arguments map[string]json.RawMessage) (*inprocess.Request, error)

	proxy    *proxyTarget
	local    func() string
	uncapped bool
	// secretData marks the Secret operations of the Kubernetes handlers.
	secretData bool
}

// secretOperations are the operations whose response objects hold the data
// of a Kubernetes Secret in a field named Data.
var secretOperations = []string{"GetKubernetesSecret", "GetKubernetesSecrets", "CreateKubernetesSecret", "UpdateKubernetesSecret"}

// The tools for the operations of the embedded API specification are built once
// per process, for an endpoint without and with the additional protection.
var (
	allTools       = sync.OnceValues(func() ([]Tool, error) { return toolsFromSpec(docs.OpenAPI, false) })
	protectedTools = sync.OnceValues(func() ([]Tool, error) { return toolsFromSpec(docs.OpenAPI, true) })
)

func generatedTools(protected bool) ([]Tool, error) {
	if protected {
		return protectedTools()
	}

	return allTools()
}

func toolsFromSpec(spec []byte, protected bool) ([]Tool, error) {
	operations, err := loadOperations(spec, protected)
	if err != nil {
		return nil, err
	}

	tools := make([]Tool, 0, len(operations))

	for i := range operations {
		op := &operations[i]

		tools = append(tools, Tool{
			Name:        op.id,
			Description: op.description,
			InputSchema: op.schema,
			ReadOnly:    isReadOnlyMethod(op.method),
			Tags:        op.tags,
			Request:     op.buildRequest,
			secretData:  slices.Contains(secretOperations, op.id),
		})
	}

	return tools, nil
}

// inProfiles reports whether the tool is part of the allowed tags.
func (tool *Tool) inProfiles(tags []string, all bool) bool {
	if all || len(tool.Tags) == 0 {
		return true
	}

	return slices.ContainsFunc(tool.Tags, func(tag string) bool { return slices.Contains(tags, tag) })
}

func (h *Handler) addTool(server *mcpsdk.Server, tool Tool) {
	schema := tool.InputSchema
	if len(schema) == 0 {
		schema = selectOnlySchema
	}

	server.AddTool(&mcpsdk.Tool{
		Name:        tool.Name,
		Title:       tool.Title,
		Description: tool.Description,
		InputSchema: schema,
		// readOnlyHint false on a writing tool also brings the protocol's
		// destructiveHint default into effect.
		Annotations: &mcpsdk.ToolAnnotations{ReadOnlyHint: tool.ReadOnly},
	}, func(ctx context.Context, req *mcpsdk.CallToolRequest) (*mcpsdk.CallToolResult, error) {
		return h.callTool(ctx, &tool, req.Params.Arguments), nil
	})
}

// callTool runs a tool call as the caller. Failures are reported as tool
// results, which is how MCP conveys execution errors to the model; protocol
// errors are left to the SDK.
//
// Order: the guidance gate may answer instead of the tool and is never
// capped; then the tool runs, its result is redacted and projected, and the
// response cap applies to what is left.
func (h *Handler) callTool(ctx context.Context, tool *Tool, rawArguments json.RawMessage) (result *mcpsdk.CallToolResult) {
	// The SDK runs tool handlers in a goroutine of its own, outside the
	// server's panic handling: a panic here would end the Portainer process.
	defer func() {
		if p := recover(); p != nil {
			log.Error().Interface("panic", p).Str("tool", tool.Name).Bytes("stack", debug.Stack()).Msg("MCP tool call panicked")

			result = errorResult("Internal error while running the tool; see the Portainer logs")
		}
	}()

	call, ok := callFromContext(ctx)
	if !ok {
		log.Error().Str("tool", tool.Name).Msg("MCP tool call without caller context")

		return errorResult(errNoCaller.Error())
	}

	arguments := map[string]json.RawMessage{}
	if !isAbsent(rawArguments) {
		if err := json.Unmarshal(rawArguments, &arguments); err != nil {
			return errorResult("Invalid arguments: expected a JSON object")
		}
	}

	if !call.settings.DisableGuidance && !h.gate.admit(call.credential.Fingerprint(), tool.Name, seconds(call.settings.GuidanceTTLSeconds, defaultGuidanceTTL)) {
		// Without this record a bounced write would look like an executed one.
		log.Info().Str("event", "guidance_bounce").Str("tool", tool.Name).Str("remote_addr", call.remoteAddr).Msg("MCP guide delivered instead of the tool call")

		return textResult(tollNotice(tool.Name))
	}

	var (
		texts   []string
		partial bool
		err     error
	)

	// Serving the guide costs nothing; everything else takes a slot.
	if tool.local == nil {
		release, limited := h.limiter.acquire(call.user, orDefault(call.settings.MaxCallsPerUser, defaultMaxCallsPerUser), orDefault(call.settings.MaxCalls, defaultMaxCalls))
		if limited != nil {
			return errorResult(limited.Error())
		}

		defer release()
	}

	switch {
	case tool.local != nil:
		texts = []string{tool.local()}
	case tool.proxy != nil:
		texts, partial, err = h.callProxy(ctx, call, tool, arguments)
	default:
		texts, partial, err = h.callOperation(ctx, call, tool, arguments)

		// Like portainer-mcp, a tool that reads does without an argument it
		// does not have, but it says so: a filter that is dropped in silence
		// makes the answer wrong. A change is not carried out on a guess.
		var unknown unknownArgumentsError
		if errors.As(err, &unknown) && tool.ReadOnly && !call.settings.ExtraProtection {
			for _, name := range unknown {
				delete(arguments, name)
			}

			texts, partial, err = h.callOperation(ctx, call, tool, arguments)
			texts = append(texts, "["+unknown.Error()+" ignored: the result does not take them into account]")
		}
	}

	if err != nil {
		log.Debug().Err(err).Str("tool", tool.Name).Msg("MCP tool call failed")

		return errorResult(err.Error())
	}

	if !tool.uncapped {
		for i := range texts {
			texts[i] = capText(texts[i], maxResponseCharacters(call.settings), partial && i == 0)
		}
	}

	return textResult(texts...)
}

func (h *Handler) callOperation(ctx context.Context, call callInfo, tool *Tool, arguments map[string]json.RawMessage) ([]string, bool, error) {
	apiRequest, err := tool.Request(arguments)
	if err != nil {
		return nil, false, fmt.Errorf("Invalid arguments: %w", err)
	}

	resp, err := h.dispatch(ctx, call, tool, apiRequest)
	if err != nil {
		return nil, false, err
	}

	body := string(resp.Body)
	redact := redactOptions{secretData: tool.secretData, environmentOnly: !call.settings.ExtraProtection}

	// Anything but 2xx is an error: a redirect was not followed and says
	// nothing about the operation.
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, false, fmt.Errorf("HTTP error %d: %s - %s", resp.StatusCode, http.StatusText(resp.StatusCode), h.errorBody(ctx, body, call, redact))
	}

	if body == "" {
		return []string{emptyBodyText(resp)}, false, nil
	}

	if isBinary(resp) {
		text, err := binaryText(resp, formatBase64, maxResponseCharacters(call.settings))

		return []string{text}, false, err
	}

	selectExpression := scalarText(arguments[selectArgument])

	result, err := h.shape(ctx, body, shapeOptions{
		selectExpression:   selectExpression,
		exposeSecretValues: call.settings.ExposeSecretValues,
		redact:             redact,
		unwrapResult:       true,
		subset:             call.settings.ExtraProtection,
		maxCharacters:      maxResponseCharacters(call.settings),
	})

	switch {
	case errors.Is(err, errNotJSON) && selectExpression == "":
		return []string{body}, false, nil
	case errors.Is(err, errNotJSON):
		return nil, false, fmt.Errorf("response was not JSON; cannot apply `select`: %w", errors.Unwrap(err))
	case err != nil:
		return nil, false, err
	}

	if result.hint != "" {
		return []string{result.text, result.hint}, result.partial, nil
	}

	return []string{result.text}, result.partial, nil
}

func (h *Handler) callProxy(ctx context.Context, call callInfo, tool *Tool, arguments map[string]json.RawMessage) ([]string, bool, error) {
	proxied, err := tool.proxy.buildRequest(arguments, call.settings.ExtraProtection, !call.settings.ExposeSecretValues)
	if err != nil {
		return nil, false, err
	}

	resp, err := h.dispatch(ctx, call, tool, proxied.req)
	if err != nil {
		return nil, false, err
	}

	body := string(resp.Body)

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		// A failed call must not look like empty data.
		return nil, false, fmt.Errorf("%s API request failed (HTTP %d) for %s %s: %s", tool.proxy.kind, resp.StatusCode, proxied.method, proxied.path, h.errorBody(ctx, body, call, redactOptions{environmentOnly: !call.settings.ExtraProtection}))
	}

	if body == "" {
		return []string{emptyBodyText(resp)}, false, nil
	}

	// A JSON document is always returned as one, so that what is redacted in
	// it does not depend on the format that was asked for.
	document := looksLikeJSON(body)

	if isBinary(resp) || (!document && proxied.format != formatText) {
		text, err := binaryText(resp, proxied.format, maxResponseCharacters(call.settings))

		return []string{text}, false, err
	}

	if resp.Partial {
		if document {
			return nil, false, fmt.Errorf("the response is larger than %d MiB; ask for less, e.g. with query_params", MaxResponseBytes>>20)
		}

		return []string{body}, true, nil
	}

	result, err := h.shape(ctx, body, shapeOptions{
		selectExpression:   scalarText(arguments[selectArgument]),
		exposeSecretValues: call.settings.ExposeSecretValues,
		redact:             redactOptions{environmentOnly: !call.settings.ExtraProtection},
		subset:             call.settings.ExtraProtection,
		maxCharacters:      maxResponseCharacters(call.settings),
	})

	switch {
	case errors.Is(err, errNotJSON) && proxied.secrets && !call.settings.ExposeSecretValues:
		// What cannot be decoded cannot be redacted.
		return nil, false, errors.New("the response for a Secret was not a JSON document and is withheld, because its secret values could not be redacted" + howToExpose)
	case errors.Is(err, errNotJSON):
		return []string{body}, false, nil // plain text such as logs: passed through
	case err != nil:
		return nil, false, err
	}

	if result.hint != "" {
		result.text += "\n\n" + result.hint
	}

	return []string{result.text}, result.partial, nil
}

// largeBodyBytes is the size from which a response is shaped one at a time.
const largeBodyBytes = 1 << 20

// shape is shapeBody, with the large responses taking turns. Decoding a
// response costs many times its size while it is redacted, projected and
// encoded again: ten megabytes of JSON become more than a hundred in memory.
// One large response at a time is shaped in the whole process, so that the
// calls in progress hold their bodies and no more. A call that waits for its
// turn gives up when its request ends.
func (h *Handler) shape(ctx context.Context, body string, options shapeOptions) (shaped, error) {
	passedThrough := options.exposeSecretValues && options.selectExpression == ""

	if h.largeShaping == nil || len(body) < largeBodyBytes || passedThrough {
		return shapeBody(ctx, body, options)
	}

	select {
	case h.largeShaping <- struct{}{}:
		defer func() { <-h.largeShaping }()
	case <-ctx.Done():
		return shaped{}, fmt.Errorf("gave up waiting to process a large response: %w", ctx.Err())
	}

	return shapeBody(ctx, body, options)
}

// errorBody prepares the body of a failed response for an error text: secret
// values are redacted when it is JSON, and it is cut short, because the
// response cap does not apply to errors and a deployment error can echo
// megabytes of upstream output.
func (h *Handler) errorBody(ctx context.Context, body string, call callInfo, redact redactOptions) string {
	if !call.settings.ExposeSecretValues {
		if result, err := h.shape(ctx, body, shapeOptions{redact: redact}); err == nil {
			body = result.text
		}
	}

	return truncateRunes(body, maxErrorBody)
}

// emptyBodyText stands in for a response without a body. Writes often answer
// that way; saying so is more use to a model than an empty text.
func emptyBodyText(resp *inprocess.Response) string {
	return fmt.Sprintf("HTTP %d %s (empty response body)", resp.StatusCode, http.StatusText(resp.StatusCode))
}

// dispatch executes the API request as the caller.
func (h *Handler) dispatch(ctx context.Context, call callInfo, tool *Tool, apiRequest *inprocess.Request) (*inprocess.Response, error) {
	apiRequest.Credential = call.credential
	apiRequest.RemoteAddr = call.remoteAddr
	apiRequest.Host = call.host
	apiRequest.Tool = tool.Name
	apiRequest.Restricted = call.settings.ExtraProtection
	apiRequest.Timeout = seconds(call.settings.TimeoutSeconds, h.dispatcher.Timeout())

	resp, err := h.dispatcher.Do(ctx, apiRequest)

	switch {
	case errors.Is(err, context.DeadlineExceeded):
		log.Warn().Err(err).Str("tool", tool.Name).Msg("MCP tool call timed out")

		return nil, timeoutError(tool.Name, apiRequest.Timeout.Seconds())
	case err != nil:
		log.Warn().Err(err).Str("tool", tool.Name).Msg("MCP tool call failed")

		return nil, fmt.Errorf("Request error: %w", err)
	}

	return resp, nil
}

// timeoutError says what a timeout means: the operation is not known to have
// failed. "Please retry" is the reflex that turns two timed-out stack creates
// into duplicate stacks.
func timeoutError(tool string, seconds float64) error {
	return fmt.Errorf("Tool '%s' timed out waiting for Portainer "+
		"(no response after %gs). The "+
		"request may still have completed server-side — Portainer keeps "+
		"processing after the client gives up. If this was a write, "+
		"verify current state first (e.g. StackList after a stack "+
		"create) instead of retrying blindly; a blind retry can create "+
		"duplicates.", tool, seconds)
}

func truncateRunes(text string, limit int) string {
	if utf8.RuneCountInString(text) <= limit {
		return text
	}

	return string([]rune(text)[:limit])
}

func textResult(texts ...string) *mcpsdk.CallToolResult {
	content := make([]mcpsdk.Content, 0, len(texts))
	for _, text := range texts {
		content = append(content, &mcpsdk.TextContent{Text: text})
	}

	return &mcpsdk.CallToolResult{Content: content}
}

// maxErrorText bounds every tool error, whatever produced it: the response
// cap does not apply to errors.
const maxErrorText = 2000

func errorResult(text string) *mcpsdk.CallToolResult {
	result := textResult(truncateRunes(text, maxErrorText))
	result.IsError = true

	return result
}
