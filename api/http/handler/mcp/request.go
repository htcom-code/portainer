package mcp

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/portainer/portainer/api/http/inprocess"

	"github.com/segmentio/encoding/json"
)

// noEmptyBodyOperations are the operations whose handler replaces stored
// settings with the request body: an empty object would wipe them (a stack
// update would lose its environment variables, a Git update its branch and
// credentials). They are sent without a body when the caller gives no body
// field, and fail with 400 instead. Every other operation that declares a
// JSON body gets `{}`, because the API rejects an empty body with
// "Invalid request payload: EOF" even when every field is optional.
//
// Ported from portainer-mcp 2.45.5, limited to the operations that exist in
// this edition. Re-audit when an operation with a JSON body is added.
var noEmptyBodyOperations = []string{
	"StackUpdate",
	"StackUpdateGit",
	"EndpointUpdate",
	"EndpointSettingsUpdate",
	"endpointRegistryAccess",
	"GitOpsSourcesUpdateAccess",
	"UpdateKubernetesServiceAccountImagePullSecrets",
	"KubernetesNamespacesToggleSystem",
	"EdgeGroupUpdate",
	"EdgeJobUpdate",
	"WebhookUpdate",
}

// buildRequest maps the arguments of a tool call to the API request of the
// operation. The select argument is not part of the request.
func (op *operation) buildRequest(arguments map[string]json.RawMessage) (*inprocess.Request, error) {
	known := map[string]bool{selectArgument: true}

	var missing []string

	for _, arg := range op.arguments {
		known[arg.name] = true

		if arg.required && isAbsent(arguments[arg.name]) {
			missing = append(missing, arg.name)
		}
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("missing required argument(s): %s", strings.Join(missing, ", "))
	}

	var unknown []string

	for name := range arguments {
		if !known[name] {
			unknown = append(unknown, name)
		}
	}

	if len(unknown) > 0 {
		sort.Strings(unknown)

		return nil, fmt.Errorf("unknown argument(s): %s", strings.Join(unknown, ", "))
	}

	req := &inprocess.Request{Method: op.method, Path: op.path, Query: url.Values{}, Header: http.Header{}}
	body := map[string]json.RawMessage{}

	for _, arg := range op.arguments {
		value := arguments[arg.name]
		if isAbsent(value) {
			continue
		}

		switch arg.in {
		case "path":
			text, err := pathValue(arg, value)
			if err != nil {
				return nil, err
			}

			req.Path = strings.ReplaceAll(req.Path, "{"+arg.wire+"}", url.PathEscape(text))
		case "query":
			for _, text := range queryValues(value, arg.explode) {
				req.Query.Add(arg.wire, text)
			}
		case "header":
			req.Header.Set(arg.wire, scalarText(value))
		case "body":
			if op.wholeBody {
				req.Body = value
			} else {
				body[arg.wire] = value
			}
		}
	}

	switch {
	case !op.jsonBody || op.wholeBody:
	case len(body) > 0:
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}

		req.Body = encoded
	case !slices.Contains(noEmptyBodyOperations, op.id):
		req.Body = []byte("{}")
	}

	return req, nil
}

// pathValue returns the text of a path argument, which must stay one path
// segment. The router matches on the decoded path, so an escaped separator
// would address another route, and with it another operation than the one the
// tool stands for: one of a profile that is not enabled, or one that is not a
// tool at all.
func pathValue(arg argument, value json.RawMessage) (string, error) {
	text := scalarText(value)

	if arg.integer {
		if _, err := strconv.ParseInt(text, 10, 64); err != nil {
			return "", fmt.Errorf("argument %s must be an integer", arg.name)
		}

		return text, nil
	}

	if text == "" || text == "." || text == ".." {
		return "", fmt.Errorf("argument %s must not be empty, \".\" or \"..\"", arg.name)
	}

	for _, r := range text {
		if r == '/' || r == '\\' || r == '%' || r == '?' || r == '#' || unicode.IsControl(r) {
			return "", fmt.Errorf("argument %s must not contain %q", arg.name, string(r))
		}
	}

	return text, nil
}

func isAbsent(value json.RawMessage) bool {
	trimmed := bytes.TrimSpace(value)

	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

// scalarText is the wire form of a JSON value in a path, query or header: a
// string without its quotes, anything else as its JSON text.
func scalarText(value json.RawMessage) string {
	var text string
	if err := json.Unmarshal(value, &text); err == nil {
		return text
	}

	return string(bytes.TrimSpace(value))
}

func queryValues(value json.RawMessage, explode bool) []string {
	var items []json.RawMessage
	if err := json.Unmarshal(value, &items); err != nil {
		return []string{scalarText(value)}
	}

	texts := make([]string, 0, len(items))
	for _, item := range items {
		texts = append(texts, scalarText(item))
	}

	if explode {
		return texts
	}

	return []string{strings.Join(texts, ",")}
}
