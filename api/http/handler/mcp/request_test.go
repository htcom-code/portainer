package mcp

import (
	"net/http"
	"testing"

	"github.com/portainer/portainer/api/docs"

	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rawArguments(t *testing.T, text string) map[string]json.RawMessage {
	t.Helper()

	arguments := map[string]json.RawMessage{}
	require.NoError(t, json.Unmarshal([]byte(text), &arguments))

	return arguments
}

func TestBuildRequest(t *testing.T) {
	t.Parallel()

	operations := operationsByID(t, []byte(testSpec), true)

	tests := []struct {
		name       string
		operation  string
		arguments  string
		wantMethod string
		wantPath   string
		wantQuery  string
		wantHeader string
		wantBody   string
		wantErr    string
	}{
		{
			name:       "path, query and header parameters",
			operation:  "ThingInspect",
			arguments:  `{"id": 7, "verbose": true, "ids": [1, 2], "X-Thing": "a b", "select": "Name"}`,
			wantMethod: http.MethodGet,
			wantPath:   "/things/7",
			wantQuery:  "ids=1%2C2&verbose=true",
			wantHeader: "a b",
		},
		{name: "an integer path value may be sent as a string", operation: "ThingInspect", arguments: `{"id": "7"}`, wantPath: "/things/7"},
		{name: "text path values are escaped", operation: "ThingPart", arguments: `{"id": 7, "name": "left wing:v1.2"}`, wantPath: "/things/7/parts/left%20wing:v1.2"},
		{
			name:      "body fields and the renamed parameter",
			operation: "ThingUpdate",
			arguments: `{"id": 7, "name": "new", "owner": {"boss": null}, "name__query": "old", "select__query": "x"}`,
			wantPath:  "/things/7",
			wantQuery: "name=old&select=x",
			wantBody:  `{"name":"new","owner":{"boss":null}}`,
		},
		{name: "null counts as absent", operation: "ThingUpdate", arguments: `{"id": 7, "name": null}`, wantErr: "missing required argument(s): name"},
		{name: "missing required arguments", operation: "ThingUpdate", arguments: `{}`, wantErr: "missing required argument(s): id, name"},
		{name: "unknown arguments", operation: "ThingInspect", arguments: `{"id": 1, "zeta": 1, "alpha": 2}`, wantErr: "unknown argument(s): alpha, zeta"},
		{name: "empty path value", operation: "ThingInspect", arguments: `{"id": ""}`, wantErr: "argument id must be an integer"},
		{name: "whole body", operation: "Delete_a_thing", arguments: `{"body": ["a", "b"]}`, wantPath: "/things", wantBody: `["a", "b"]`},
		{name: "whole body left out", operation: "Delete_a_thing", arguments: `{}`, wantPath: "/things"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req, err := operations[tt.operation].buildRequest(rawArguments(t, tt.arguments))
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)

			if tt.wantMethod != "" {
				assert.Equal(t, tt.wantMethod, req.Method)
			}

			assert.Equal(t, tt.wantPath, req.Path)
			assert.Equal(t, tt.wantQuery, req.Query.Encode())
			assert.Equal(t, tt.wantHeader, req.Header.Get("X-Thing"))
			assert.Equal(t, tt.wantBody, string(req.Body))
		})
	}
}

// The API rejects an empty body on a route that declares a JSON body, even
// when every field is optional, so `{}` is sent. Not for the operations that
// would take `{}` as "clear everything".
func TestBuildRequest_emptyJSONBody(t *testing.T) {
	t.Parallel()

	operations := operationsByID(t, docs.OpenAPI, true)

	tests := []struct {
		name      string
		operation string
		arguments string
		wantBody  string
	}{
		{name: "no body field given", operation: "StackGitRedeploy", arguments: `{"id": 3, "endpointId": 1}`, wantBody: `{}`},
		{name: "given fields are sent as they are", operation: "StackGitRedeploy", arguments: `{"id": 3, "endpointId": 1, "Prune": true}`, wantBody: `{"Prune":true}`},
		{name: "operation without a body", operation: "StackStart", arguments: `{"id": 3, "endpointId": 1}`, wantBody: ``},
		{name: "GET", operation: "StackList", arguments: `{}`, wantBody: ``},
		{name: "excluded: a bare call would wipe the stack's settings", operation: "StackUpdate", arguments: `{"id": 3, "endpointId": 1}`, wantBody: ``},
		{name: "excluded operation with fields", operation: "StackUpdate", arguments: `{"id": 3, "endpointId": 1, "Prune": true}`, wantBody: `{"Prune":true}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req, err := operations[tt.operation].buildRequest(rawArguments(t, tt.arguments))
			require.NoError(t, err)
			assert.Equal(t, tt.wantBody, string(req.Body))
		})
	}

	for _, name := range noEmptyBodyOperations {
		op := operations[name]

		arguments := map[string]json.RawMessage{}
		for _, arg := range op.arguments {
			if arg.required {
				arguments[arg.name] = json.RawMessage(`1`)
			}
		}

		if hasRequiredBodyField(op) {
			continue
		}

		req, err := op.buildRequest(arguments)
		require.NoError(t, err, name)
		assert.Empty(t, req.Body, name)
	}
}

func hasRequiredBodyField(op *operation) bool {
	for _, arg := range op.arguments {
		if arg.in == "body" && arg.required {
			return true
		}
	}

	return false
}

// A path argument stays one path segment. The router matches the decoded
// path, so an escaped separator would address another route: an operation of
// a profile that is not enabled, or one that is not a tool at all.
func TestBuildRequest_pathArgumentsCannotLeaveTheirSegment(t *testing.T) {
	t.Parallel()

	operations := operationsByID(t, []byte(testSpec), true)

	tests := []struct {
		operation string
		arguments string
		wantErr   string
	}{
		{operation: "ThingInspect", arguments: `{"id": "1/registries"}`, wantErr: "argument id must be an integer"},
		{operation: "ThingInspect", arguments: `{"id": "1/kubernetes/helm/myrelease"}`, wantErr: "argument id must be an integer"},
		{operation: "ThingInspect", arguments: `{"id": "1%2Fregistries"}`, wantErr: "argument id must be an integer"},
		{operation: "ThingInspect", arguments: `{"id": 1.5}`, wantErr: "argument id must be an integer"},
		{operation: "ThingInspect", arguments: `{"id": [1]}`, wantErr: "argument id must be an integer"},
		{operation: "ThingInspect", arguments: `{"id": " 1"}`, wantErr: "argument id must be an integer"},
		{operation: "ThingPart", arguments: `{"id": 1, "name": "a/b"}`, wantErr: `argument name must not contain "/"`},
		{operation: "ThingPart", arguments: `{"id": 1, "name": "a\\b"}`, wantErr: `argument name must not contain "\\"`},
		{operation: "ThingPart", arguments: `{"id": 1, "name": "a%2Fb"}`, wantErr: `argument name must not contain "%"`},
		{operation: "ThingPart", arguments: `{"id": 1, "name": "a?b"}`, wantErr: `argument name must not contain "?"`},
		{operation: "ThingPart", arguments: `{"id": 1, "name": "a#b"}`, wantErr: `argument name must not contain "#"`},
		{operation: "ThingPart", arguments: `{"id": 1, "name": "a\nb"}`, wantErr: `argument name must not contain "\n"`},
		{operation: "ThingPart", arguments: `{"id": 1, "name": ".."}`, wantErr: `argument name must not be empty, "." or ".."`},
		{operation: "ThingPart", arguments: `{"id": 1, "name": "."}`, wantErr: `argument name must not be empty, "." or ".."`},
		{operation: "ThingPart", arguments: `{"id": 1, "name": ""}`, wantErr: `argument name must not be empty, "." or ".."`},
	}

	for _, tt := range tests {
		_, err := operations[tt.operation].buildRequest(rawArguments(t, tt.arguments))
		require.EqualError(t, err, tt.wantErr, tt.arguments)
	}

	// Every path parameter of the real specification is checked one way or
	// the other, and the common identifiers are integers.
	for name, op := range operationsByID(t, docs.OpenAPI, true) {
		for _, arg := range op.arguments {
			if arg.in == "path" && (arg.wire == "id" || arg.wire == "environmentId" || arg.wire == "endpointId") {
				assert.True(t, arg.integer, "%s: path parameter %s is not declared as an integer", name, arg.wire)
			}
		}
	}
}
