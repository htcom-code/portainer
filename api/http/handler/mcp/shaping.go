package mcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/portainer/portainer/pkg/third_party/jmespath"

	"github.com/segmentio/encoding/json"
)

// Limits that keep one tool call from exhausting the server. Unlike the
// standalone portainer-mcp, this code runs inside the Portainer process.
const (
	// maxSelectLength bounds the select expression, in characters.
	maxSelectLength = 10_000
	// stepsPerResponseByte is how many evaluation steps a select gets per
	// byte of the response, on top of the fixed allowance.
	stepsPerResponseByte = 8
	// maxSelectDuration ends an evaluation however little it was charged.
	maxSelectDuration = 10 * time.Second
	// maxJSONDepth bounds the nesting of a response that is decoded, because
	// redaction and projection recurse over it.
	maxJSONDepth = 200
	// shapedBytesPerCharacter bounds the serialized result by the response
	// cap. Anything longer is cut by the cap anyway, so the rest is not
	// produced at all.
	shapedBytesPerCharacter = 8
)

const selectDescription = "Optional JMESPath expression to project the response server-side. " +
	"Use it on noisy endpoints to drop fields you don't need — e.g. " +
	"`[].{id:Id,name:Name,type:Type}` for a list of environments, " +
	"`{kind:Kind,name:metadata.name,phase:status.phase}` for a single K8s object, or " +
	"`items[?status.phase!='Running'].metadata.name` to filter. " +
	"Omit to receive the full response (subject to the global size cap)."

// selectSubsetDescription is added while the additional protection is on.
const selectSubsetDescription = " " +
	"A subset of JMESPath is supported: fields, indexes, slices, `[*]`/`[]` projections, " +
	"`[?…]` filters with comparisons and &&, ||, !, pipes, one level of multi-select " +
	"(`[a,b]` or `{k:a}`, nesting allowed, but not applied to the result of another multi-select), " +
	"and the functions length, contains, starts_with, ends_with, keys, values, sort, sort_by, " +
	"min_by, max_by, reverse, sum, avg, min, max, abs, ceil, floor, type, to_number and join."

// selectSubsetHelp ends the refusal of an expression outside the subset.
const selectSubsetHelp = "Supported: fields, indexes, slices, [*] and [] projections, [?…] filters, pipes, " +
	"string/number/boolean/null literals, a multi-select ([a,b] or {k:a}) that is not applied to the result of another one, " +
	"and the functions length, contains, starts_with, ends_with, keys, values, sort, sort_by, min_by, max_by, reverse, " +
	"sum, avg, min, max, abs, ceil, floor, type, to_number and join. " +
	"Examples: `[].{id:Id,name:Name}` · `items[?status.phase=='Running'].metadata.name` · `sort_by(@, &Name)[0:5].Name`"

var (
	errNotJSON       = errors.New("response was not JSON")
	errSelectTooLong = fmt.Errorf("`select` is longer than %d characters", maxSelectLength)
)

// project applies a JMESPath expression to a decoded JSON document. The whole
// language is accepted, within a budget of steps, memory and time. With subset
// only the part is accepted whose cost is linear in the document by
// construction; the evaluator refuses the rest before it evaluates anything.
func project(ctx context.Context, data any, expression string, bodySize int, subset bool) (any, error) {
	return projectWithin(ctx, data, expression, bodySize, subset, maxSelectDuration)
}

// projectWithin is project with the time allowed for the evaluation.
func projectWithin(ctx context.Context, data any, expression string, bodySize int, subset bool, allowed time.Duration) (any, error) {
	if utf8.RuneCountInString(expression) > maxSelectLength {
		return nil, errSelectTooLong
	}

	// An ordinary expression takes a number of steps that is linear in the
	// response, so the allowance grows with it: a filter over a list of
	// millions of small values is honest work. The memory an evaluation may
	// allocate does not grow.
	limits := jmespath.DefaultLimits
	limits.Steps += stepsPerResponseByte * int64(bodySize)

	// Whatever the limits miss, an evaluation ends: it can hold the turn that
	// all large responses share.
	evaluation, cancel := context.WithTimeout(ctx, allowed)
	defer cancel()

	search := jmespath.SearchAll
	if subset {
		search = jmespath.Search
	}

	result, err := search(evaluation, expression, data, limits)

	var (
		refused *jmespath.SubsetError
		limit   *jmespath.LimitError
	)

	switch {
	case errors.As(err, &refused):
		return nil, fmt.Errorf("`select` is not supported as written: %s. %s", refused.Reason, selectSubsetHelp)
	case errors.As(err, &limit):
		return nil, fmt.Errorf("`select` is too expensive to evaluate: %w. Select fewer fields at once, or filter less", err)
	case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
		return nil, fmt.Errorf("`select` took longer than %s to evaluate. Select fewer fields at once, or filter less", allowed)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return nil, err
	case err != nil:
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
	// subset confines the select expression; see project.
	subset bool
	// maxCharacters is the response cap the result is produced for.
	maxCharacters int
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
	// partial is set when the text was cut before its end.
	partial bool
}

// shapeBody redacts secret values in a JSON body and projects it. It returns
// errNotJSON for a body that cannot be decoded; the caller decides whether
// that matters.
func shapeBody(ctx context.Context, body string, options shapeOptions) (shaped, error) {
	if options.exposeSecretValues && options.selectExpression == "" {
		return shaped{text: body}, nil
	}

	// Only what starts like a JSON document is measured: a binary body such
	// as an image archive is full of brackets and is not JSON at all.
	if looksLikeJSON(body) && jsonDepth(body) > maxJSONDepth {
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
		if data, err = project(ctx, data, options.selectExpression, len(body), options.subset); err != nil {
			return shaped{}, err
		}
	}

	result := shaped{}
	result.text, result.partial = encodeBounded(data, shapedBytesPerCharacter*orDefault(options.maxCharacters, defaultMaxResponseCharacters))

	if !options.exposeSecretValues {
		result.hint = redactionHint(result.text)
	}

	return result, nil
}

func looksLikeJSON(text string) bool {
	trimmed := strings.TrimLeft(text, " \t\r\n")

	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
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
