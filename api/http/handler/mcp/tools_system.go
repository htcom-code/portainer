package mcp

import (
	"net/http"

	"github.com/portainer/portainer/api/http/inprocess"

	"github.com/segmentio/encoding/json"
)

// BuiltinTools returns the tools that are always served.
func BuiltinTools() []Tool {
	return []Tool{systemStatusTool()}
}

func systemStatusTool() Tool {
	return Tool{
		Name:        "systemStatus",
		Title:       "System status",
		Description: "Retrieve the status of the Portainer instance: its version and instance ID.",
		ReadOnly:    true,
		Request: func(json.RawMessage) (*inprocess.Request, error) {
			return &inprocess.Request{Method: http.MethodGet, Path: "/system/status"}, nil
		},
	}
}
