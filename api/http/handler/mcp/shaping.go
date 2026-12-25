package mcp

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jmespath/go-jmespath"
	"github.com/segmentio/encoding/json"
)

// maxResponseCharacters caps the text of a tool result. It has to trigger
// before the output limit of MCP clients (about 62,000 characters of dense
// JSON for Claude Code), so that the hint below reaches the model instead of
// the client's generic "saved to file" message.
const maxResponseCharacters = 50_000

// Limits that keep one tool call from exhausting the server. Unlike the
// standalone portainer-mcp, this code runs inside the Portainer process.
const (
	// maxSelectLength bounds the select expression, in characters.
	maxSelectLength = 2000
	// maxSelectNesting bounds the nesting of brackets in the expression.
	maxSelectNesting = 32
	// maxSelectWork bounds the size of the response multiplied by how often
	// the expression can repeat it. A multi-select such as [@,@] refers to its
	// input twice, and a chain of them doubles the result at every stage:
	// thirty stages turn a hundred bytes into a hundred gigabytes.
	maxSelectWork = 32 << 20
	// maxJSONDepth bounds the nesting of a response that is decoded, because
	// redaction and projection recurse over it.
	maxJSONDepth = 200
	// maxShapedBytes bounds the serialized result. Anything longer is cut by
	// the response cap anyway, so the rest is not produced at all.
	maxShapedBytes = 8 * maxResponseCharacters
)

const selectDescription = "Optional JMESPath expression to project the response server-side. " +
	"Use it on noisy endpoints to drop fields you don't need — e.g. " +
	"`[].{id:Id,name:Name,type:Type}` for a list of environments, or " +
	"`{kind:Kind,name:metadata.name,phase:status.phase}` for a single K8s object. " +
	"Omit to receive the full response (subject to the global size cap)."

var (
	errNotJSON       = errors.New("response was not JSON")
	errSelectTooLong = fmt.Errorf("`select` is longer than %d characters", maxSelectLength)
)

// checkSelect refuses an expression that is too long, nested too deeply, or
// that could multiply a response of bodySize bytes beyond maxSelectWork. The
// multiplication is estimated from the text alone: every multi-select list or
// hash can repeat its input once per element, and a function call is counted
// as two because to_string can double a string by escaping it. The estimate
// errs on the side of refusing.
func checkSelect(expression string, bodySize int) error {
	if utf8.RuneCountInString(expression) > maxSelectLength {
		return errSelectTooLong
	}

	var (
		quote  byte
		groups []int // elements counted so far in each open bracket
		factor = 1
		work   = max(bodySize, 1024)
	)

	for i := 0; i < len(expression); i++ {
		c := expression[i]

		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}

			continue
		}

		switch c {
		case '\'', '"', '`':
			quote = c
		case '[', '{', '(':
			if len(groups) == maxSelectNesting {
				return fmt.Errorf("`select` nests brackets more than %d deep", maxSelectNesting)
			}

			groups = append(groups, 1)
		case ',':
			if len(groups) > 0 {
				groups[len(groups)-1]++
			}
		case ']', '}', ')':
			if len(groups) == 0 {
				continue // left to the parser to report
			}

			elements := groups[len(groups)-1]
			groups = groups[:len(groups)-1]

			if c == ')' {
				elements = max(elements, 2)
			}

			if factor *= elements; factor*work > maxSelectWork {
				return fmt.Errorf("`select` is too complex for a response of %d bytes: its multi-select lists, hashes and function calls could "+
					"repeat the data more than %d times. Use fewer of them, or select fewer fields at once", bodySize, maxSelectWork/work)
			}
		}
	}

	return nil
}

// project applies a JMESPath expression to a decoded JSON document.
func project(data any, expression string) (any, error) {
	result, err := jmespath.Search(expression, data)
	if err != nil {
		// A model that nests the expression in a JSON tool call often escapes
		// quoted identifiers twice; the parser's message does not say so.
		hint := ""
		if strings.Contains(expression, `\"`) {
			hint = " (the expression contains literal backslash-escaped quotes; " +
				"send plain double quotes around dotted keys, or avoid " +
				"quoting entirely with a function filter such as " +
				"[?contains(metadata.name, 'foo')])"
		}

		return nil, fmt.Errorf("invalid JMESPath expression %q: %w%s", expression, err, hint)
	}

	return result, nil
}

// shapeOptions select what shapeBody does with a JSON body.
type shapeOptions struct {
	selectExpression   string
	exposeSecretValues bool
	redact             redactOptions
	// unwrapResult makes a body that is an object with the single key
	// "result" stand for the value of that key, so that a caller writes
	// `[].Id` against a list wrapped that way.
	unwrapResult bool
}

// shaped is a response body after redaction and projection.
type shaped struct {
	text string
	// hint is empty when nothing redacted is left in the text.
	hint string
	// partial is set when the text was cut at maxShapedBytes.
	partial bool
}

// shapeBody redacts secret values in a JSON body and projects it. It returns
// errNotJSON for a body that cannot be decoded; the caller decides whether
// that matters.
func shapeBody(body string, options shapeOptions) (shaped, error) {
	if options.exposeSecretValues && options.selectExpression == "" {
		return shaped{text: body}, nil
	}

	if options.selectExpression != "" {
		if err := checkSelect(options.selectExpression, len(body)); err != nil {
			return shaped{}, err
		}
	}

	if depth := jsonDepth(body); depth > maxJSONDepth {
		return shaped{}, fmt.Errorf("the response is nested more than %d levels deep and cannot be processed", maxJSONDepth)
	}

	var data any
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return shaped{}, fmt.Errorf("%w: %w", errNotJSON, err)
	}

	if object, ok := data.(map[string]any); ok && options.unwrapResult && len(object) == 1 {
		if inner, ok := object["result"]; ok {
			data = inner
		}
	}

	if !options.exposeSecretValues {
		redactSecrets(data, options.redact)
	}

	if options.selectExpression != "" {
		var err error
		if data, err = project(data, options.selectExpression); err != nil {
			return shaped{}, err
		}
	}

	result := shaped{}
	result.text, result.partial = encodeBounded(data, maxShapedBytes)

	if !options.exposeSecretValues {
		result.hint = redactionHint(result.text)
	}

	return result, nil
}

// jsonDepth returns the deepest nesting of arrays and objects in a JSON text,
// without decoding it.
func jsonDepth(text string) int {
	depth, deepest, inString := 0, 0, false

	for i := 0; i < len(text); i++ {
		c := text[i]

		if inString {
			switch c {
			case '\\':
				i++
			case '"':
				inString = false
			}

			continue
		}

		switch c {
		case '"':
			inString = true
		case '[', '{':
			depth++
			deepest = max(deepest, depth)
		case ']', '}':
			depth--
		}
	}

	return deepest
}

// encodeBounded serializes a decoded JSON value and stops once the output has
// reached limit bytes; the second result tells whether it stopped. A projected
// value can share one sub-value in many places, so that its serialized form is
// far larger than what is held in memory: it is never produced past the limit.
func encodeBounded(value any, limit int) (string, bool) {
	e := boundedEncoder{limit: limit}
	e.encode(value)

	return e.out.String(), e.full
}

type boundedEncoder struct {
	out   bytes.Buffer
	limit int
	full  bool
}

func (e *boundedEncoder) encode(value any) {
	if e.full {
		return
	}

	if e.out.Len() >= e.limit {
		e.full = true

		return
	}

	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}

		sort.Strings(keys)

		e.out.WriteByte('{')

		for i, key := range keys {
			if i > 0 {
				e.out.WriteByte(',')
			}

			e.scalar(key)
			e.out.WriteByte(':')
			e.encode(typed[key])
		}

		e.out.WriteByte('}')
	case []any:
		e.out.WriteByte('[')

		for i, item := range typed {
			if i > 0 {
				e.out.WriteByte(',')
			}

			e.encode(item)
		}

		e.out.WriteByte(']')
	default:
		e.scalar(value)
	}
}

func (e *boundedEncoder) scalar(value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		encoded = []byte("null")
	}

	e.out.Write(encoded)
}

// capText truncates a text to the response cap and says how to get less.
// partial tells that the text is itself only the beginning of the response.
func capText(text string, limit int, partial bool) string {
	if len(text) <= limit && !partial {
		return text // no more bytes than the limit, so no more characters
	}

	length := utf8.RuneCountInString(text)
	if length <= limit && !partial {
		return text
	}

	cut := 0
	for i := range text {
		if cut == limit {
			text = text[:i]

			break
		}

		cut++
	}

	size := strconv.Itoa(length)
	if partial {
		size = "more than " + size
	}

	return text + fmt.Sprintf("\n\n[truncated: response was %s chars, capped at %d. Retry with a JMESPath "+
		"`select` to project just the fields you need — e.g. "+
		"`select=\"[].{id:Id,name:Name}\"` for a list response, "+
		"or `select=\"{name:metadata.name,phase:status.phase}\"` "+
		"for a single object.]", size, limit)
}
