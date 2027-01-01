package mcp

import (
	"time"

	portainer "github.com/portainer/portainer/api"
)

// The limits in effect when the settings leave them at zero. The time limit of
// a call is then that of the dispatcher.
const (
	// defaultMaxResponseCharacters caps the text of a tool result. It has to
	// trigger before the output limit of MCP clients (about 62,000 characters
	// of dense JSON for Claude Code), so that the hint reaches the model
	// instead of the client's generic "saved to file" message.
	defaultMaxResponseCharacters = 50_000
	// defaultGuidanceTTL is how long a caller may stay idle before the guide
	// is delivered again: the closest observable sign of a new conversation.
	defaultGuidanceTTL = 30 * time.Minute
	// defaultMaxCallsPerUser is how many tool calls one user may have in
	// progress, with whatever credentials. Every session of a user counts
	// together, and a client sends several calls at once.
	defaultMaxCallsPerUser = 16
	// defaultMaxCalls is how many tool calls may be in progress in all. A
	// call can hold a large response, so this bounds the memory the endpoint
	// can take from the server.
	defaultMaxCalls = 32

	// MaxResponseBytes bounds the response of one API call made by a tool.
	MaxResponseBytes int64 = 32 << 20
	// maxRequestBytes bounds the request of an MCP client. It can carry a
	// file, which base64 makes a third larger.
	maxRequestBytes int64 = 100 << 20
)

func orDefault(value, fallback int) int {
	if value > 0 {
		return value
	}

	return fallback
}

func seconds(value int, fallback time.Duration) time.Duration {
	if value > 0 {
		return time.Duration(value) * time.Second
	}

	return fallback
}

func maxResponseCharacters(settings portainer.MCPSettings) int {
	return orDefault(settings.MaxResponseCharacters, defaultMaxResponseCharacters)
}
