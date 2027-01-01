package mcp

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"mime/multipart"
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

		absent := isAbsent(arguments[arg.name])

		if arg.file {
			known[arg.name+base64Suffix] = true
			known[arg.name+filenameSuffix] = true
			absent = absent && isAbsent(arguments[arg.name+base64Suffix])
		}

		if arg.required && absent {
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

		return nil, unknownArgumentsError(unknown)
	}

	req := &inprocess.Request{Method: op.method, Path: op.path, Query: url.Values{}, Header: http.Header{}}
	body := map[string]json.RawMessage{}

	if op.multipart {
		if err := op.writeForm(req, arguments); err != nil {
			return nil, err
		}
	}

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

// writeForm sets the body of a multipart operation.
func (op *operation) writeForm(req *inprocess.Request, arguments map[string]json.RawMessage) error {
	var body bytes.Buffer

	form := multipart.NewWriter(&body)

	for _, arg := range op.arguments {
		if arg.in != "form" {
			continue
		}

		value, encoded := arguments[arg.name], arguments[arg.name+base64Suffix]

		switch {
		case !arg.file && !isAbsent(value):
			if err := form.WriteField(arg.wire, scalarText(value)); err != nil {
				return err
			}
		case arg.file && (!isAbsent(value) || !isAbsent(encoded)):
			content, err := fileContent(arg.name, value, encoded)
			if err != nil {
				return err
			}

			name := arg.wire
			if given := arguments[arg.name+filenameSuffix]; !isAbsent(given) {
				name = scalarText(given)
			}

			part, err := form.CreateFormFile(arg.wire, name)
			if err != nil {
				return err
			}

			if _, err := part.Write(content); err != nil {
				return err
			}
		}
	}

	if err := form.Close(); err != nil {
		return err
	}

	req.Body = body.Bytes()
	req.Header.Set("Content-Type", form.FormDataContentType())

	return nil
}

// fileContent returns the content of a file given as text or as base64. A
// structured value is its JSON text: a model may send a compose file in JSON
// form without quoting it.
func fileContent(name string, text, encoded json.RawMessage) ([]byte, error) {
	if isAbsent(encoded) {
		return []byte(scalarText(text)), nil
	}

	if !isAbsent(text) {
		return nil, fmt.Errorf("give either %s or %s, not both", name, name+base64Suffix)
	}

	content, err := decodeBase64(scalarText(encoded))
	if err != nil {
		return nil, fmt.Errorf("%s is not valid base64: %w", name+base64Suffix, err)
	}

	return content, nil
}

// decodeBase64 accepts standard base64 with line breaks, as the base64
// command prints it.
func decodeBase64(text string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
}

// unknownArgumentsError names the arguments that an operation does not have.
type unknownArgumentsError []string

func (names unknownArgumentsError) Error() string {
	return "unknown argument(s): " + strings.Join(names, ", ")
}
