package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/portainer/portainer/api/http/inprocess"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog/log"
	"github.com/segmentio/encoding/json"
)

var emptyObjectSchema = json.RawMessage(`{"type":"object","additionalProperties":false}`)

var errNoCaller = errors.New("the tool call is not associated with an authenticated request")

// Tool is an MCP tool backed by one API operation. It carries no SDK type so
// that tool definitions can be generated from the API specification.
type Tool struct {
	Name        string
	Title       string
	Description string
	// InputSchema is the JSON Schema of the arguments. Its type must be
	// "object". When empty the tool takes no arguments.
	InputSchema json.RawMessage
	// ReadOnly tells clients that the tool does not change anything.
	ReadOnly bool
	// Request maps the arguments of a call to the API operation to execute.
	// The credential and the caller's address are filled in by the handler.
	Request func(arguments json.RawMessage) (*inprocess.Request, error)
}

func (h *Handler) addTool(server *mcpsdk.Server, tool Tool) {
	schema := tool.InputSchema
	if len(schema) == 0 {
		schema = emptyObjectSchema
	}

	server.AddTool(&mcpsdk.Tool{
		Name:        tool.Name,
		Title:       tool.Title,
		Description: tool.Description,
		InputSchema: schema,
		Annotations: &mcpsdk.ToolAnnotations{ReadOnlyHint: tool.ReadOnly},
	}, func(ctx context.Context, req *mcpsdk.CallToolRequest) (*mcpsdk.CallToolResult, error) {
		return h.callTool(ctx, tool, req.Params.Arguments), nil
	})
}

// callTool executes the tool's API operation as the caller. Failures are
// reported as tool results, which is how MCP conveys execution errors to the
// model; protocol errors are left to the SDK.
func (h *Handler) callTool(ctx context.Context, tool Tool, arguments json.RawMessage) *mcpsdk.CallToolResult {
	caller, ok := callerFromContext(ctx)
	if !ok {
		log.Error().Str("tool", tool.Name).Msg("MCP tool call without caller context")

		return errorResult(errNoCaller.Error())
	}

	apiRequest, err := tool.Request(arguments)
	if err != nil {
		return errorResult(fmt.Sprintf("Invalid arguments: %s", err))
	}

	apiRequest.Credential = caller.credential
	apiRequest.RemoteAddr = caller.remoteAddr
	apiRequest.Host = caller.host

	resp, err := h.dispatcher.Do(ctx, apiRequest)
	if err != nil {
		log.Warn().Err(err).Str("tool", tool.Name).Msg("MCP tool call failed")

		return errorResult(fmt.Sprintf("The request could not be completed: %s", err))
	}

	return resultFromResponse(resp)
}

func resultFromResponse(resp *inprocess.Response) *mcpsdk.CallToolResult {
	text := string(resp.Body)

	if resp.StatusCode >= http.StatusBadRequest {
		return errorResult(fmt.Sprintf("HTTP %d %s: %s", resp.StatusCode, http.StatusText(resp.StatusCode), text))
	}

	if text == "" {
		text = fmt.Sprintf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	return &mcpsdk.CallToolResult{Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: text}}}
}

func errorResult(text string) *mcpsdk.CallToolResult {
	return &mcpsdk.CallToolResult{
		IsError: true,
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: text}},
	}
}
