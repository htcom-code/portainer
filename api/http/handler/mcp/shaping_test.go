package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decode(t *testing.T, text string) any {
	t.Helper()

	var data any
	require.NoError(t, json.Unmarshal([]byte(text), &data))

	return data
}

func TestProject(t *testing.T) {
	t.Parallel()

	data := decode(t, `[{"Id": 1, "Name": "a", "metadata": {"name": "x"}}, {"Id": 2, "Name": "b", "metadata": {"name": "y"}}]`)

	tests := []struct {
		expression string
		want       string
		wantErr    []string
	}{
		{expression: "[].Id", want: `[1,2]`},
		{expression: "[].{id:Id,name:Name}", want: `[{"id":1,"name":"a"},{"id":2,"name":"b"}]`},
		{expression: "[?contains(metadata.name, 'y')].Name", want: `["b"]`},
		{expression: "length(@)", want: `2`},
		{expression: "missing", want: `null`},
		{expression: "[", wantErr: []string{`invalid JMESPath expression "["`}},
		{
			// The escaping a model adds when it nests the expression in JSON.
			expression: `[].\"metadata.name\"`,
			wantErr:    []string{"invalid JMESPath expression", "literal backslash-escaped quotes", "[?contains(metadata.name, 'foo')]"},
		},
	}

	for _, tt := range tests {
		got, err := project(t.Context(), data, tt.expression, 1000, true)

		if tt.wantErr != nil {
			require.Error(t, err, tt.expression)

			for _, part := range tt.wantErr {
				assert.Contains(t, err.Error(), part)
			}

			if !strings.Contains(tt.expression, `\"`) {
				assert.NotContains(t, err.Error(), "backslash")
			}

			continue
		}

		require.NoError(t, err, tt.expression)

		encoded, err := json.Marshal(got)
		require.NoError(t, err)
		assert.JSONEq(t, tt.want, string(encoded), tt.expression)
	}
}

func TestShapeBody(t *testing.T) {
	t.Parallel()

	const stack = `{"Id": 4, "Name": "web", "Env": [{"name": "TOKEN", "value": "s3cret"}, {"name": "MODE", "value": "prod"}]}`

	tests := []struct {
		name     string
		body     string
		options  shapeOptions
		want     string
		wantHint string
		wantErr  error
	}{
		{
			name:     "redacts without select and reports the count",
			body:     stack,
			want:     `{"Id":4,"Name":"web","Env":[{"name":"TOKEN","value":"[REDACTED]"},{"name":"MODE","value":"[REDACTED]"}]}`,
			wantHint: "[2 secret value(s) redacted; an administrator can enable ExposeSecretValues in the Portainer MCP settings to disclose them]",
		},
		{
			// A select of the env field must not read around the redaction.
			name:     "redacts before the projection",
			body:     stack,
			options:  shapeOptions{subset: true, selectExpression: "Env[0].value"},
			want:     `"[REDACTED]"`,
			wantHint: "[1 secret value(s) redacted; an administrator can enable ExposeSecretValues in the Portainer MCP settings to disclose them]",
		},
		{
			name:    "no hint when the projection drops every redacted value",
			body:    stack,
			options: shapeOptions{subset: true, selectExpression: "{id:Id,name:Name}"},
			want:    `{"id":4,"name":"web"}`,
		},
		{
			name:    "exposes the values when allowed",
			body:    stack,
			options: shapeOptions{subset: true, exposeSecretValues: true, selectExpression: "Env[0].value"},
			want:    `"s3cret"`,
		},
		{
			name:    "exposed and no select: the body is returned untouched",
			body:    `{"a" :  1}`,
			options: shapeOptions{subset: true, exposeSecretValues: true},
			want:    `{"a" :  1}`,
		},
		{
			name:    "unwraps a result envelope around a list",
			body:    `{"result": [{"Id": 1}, {"Id": 2}]}`,
			options: shapeOptions{subset: true, selectExpression: "[].Id", unwrapResult: true},
			want:    `[1,2]`,
		},
		{
			name:     "redacts inside an unwrapped envelope",
			body:     `{"result": [{"Env": ["A=1"]}]}`,
			options:  shapeOptions{subset: true, unwrapResult: true},
			want:     `[{"Env":["A=[REDACTED]"]}]`,
			wantHint: "[1 secret value(s) redacted; an administrator can enable ExposeSecretValues in the Portainer MCP settings to disclose them]",
		},
		{
			name:    "an object with more than the result key is not an envelope",
			body:    `{"result": [1], "total": 1}`,
			options: shapeOptions{subset: true, selectExpression: "total", unwrapResult: true},
			want:    `1`,
		},
		{
			name:    "the proxies do not unwrap",
			body:    `{"result": [1]}`,
			options: shapeOptions{subset: true, selectExpression: "result[0]"},
			want:    `1`,
		},
		{name: "list root", body: `[{"Id": 1}]`, options: shapeOptions{subset: true, selectExpression: "[0].Id"}, want: `1`},
		{name: "not JSON", body: "plain text", wantErr: errNotJSON},
		{name: "not JSON with select", body: "plain text", options: shapeOptions{subset: true, selectExpression: "a"}, wantErr: errNotJSON},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := shapeBody(t.Context(), tt.body, tt.options)
			got, hint := result.text, result.hint

			require.False(t, result.partial)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)

			if tt.options.exposeSecretValues && tt.options.selectExpression == "" {
				assert.Equal(t, tt.want, got)
			} else {
				assert.JSONEq(t, tt.want, got)
			}

			assert.Equal(t, tt.wantHint, hint)
		})
	}

	_, err := shapeBody(t.Context(), stack, shapeOptions{subset: true, selectExpression: "["})
	require.ErrorContains(t, err, "invalid JMESPath expression")
	require.NotErrorIs(t, err, errNotJSON)
}

func TestCapText(t *testing.T) {
	t.Parallel()

	const hint = "\n\n[truncated: response was 12 chars, capped at 10. Retry with a JMESPath `select` to project just the fields you need — e.g. " +
		"`select=\"[].{id:Id,name:Name}\"` for a list response, or `select=\"{name:metadata.name,phase:status.phase}\"` for a single object.]"

	tests := []struct {
		name string
		text string
		want string
	}{
		{name: "under the limit", text: "123456789", want: "123456789"},
		{name: "at the limit", text: "1234567890", want: "1234567890"},
		{name: "over the limit", text: "123456789012", want: "1234567890" + hint},
		// The cap counts characters, not bytes.
		{name: "multi-byte text at the limit", text: "ééééééééé€", want: "ééééééééé€"},
		{name: "multi-byte text over the limit", text: "ééééééééé€12", want: "ééééééééé€" + hint},
	}

	for _, tt := range tests {
		assert.Equal(t, tt.want, capText(tt.text, 10, false), tt.name)
	}

	// A text that is itself only the beginning of the response.
	assert.Equal(t, "1234567890"+strings.Replace(hint, "was 12 chars", "was more than 12 chars", 1), capText("123456789012", 10, true))
	assert.Contains(t, capText("12345", 10, true), "was more than 5 chars")

	assert.Equal(t, 50_000, defaultMaxResponseCharacters)
}

// A select must not be able to exhaust the server. Only the part of JMESPath
// whose cost is linear in the response is accepted; every expression that
// multiplies is outside it and is refused before anything is evaluated. The
// evaluator's own tests cover the subset, its linearity and the budget behind
// it.
func TestProject_expensiveExpressions(t *testing.T) {
	t.Parallel()

	const ten = "`[0,0,0,0,0,0,0,0,0,0]`"

	nest := func(depth int, wrap func(string) string) string {
		expression := "`0`"
		for range depth {
			expression = wrap(expression)
		}

		return expression
	}

	tests := []struct {
		name       string
		expression string
	}{
		{name: "nested projections over a literal", expression: nest(10, func(inner string) string { return ten + "[*].[" + inner + "]" })},
		{name: "nested map over a literal", expression: nest(8, func(inner string) string { return "map(&" + inner + "," + ten + ")" })},
		{name: "nested filters that keep nothing", expression: nest(9, func(inner string) string { return ten + "[?" + inner + "]" })},
		{name: "doubling chain, flattened", expression: strings.Repeat("[@,@]|", 30) + "[@,@]" + strings.Repeat("[]", 30)},
		{name: "doubling chain without the current node", expression: strings.Repeat("[[*],[*]]|[]|", 30) + "[]"},
		{name: "doubling with hashes, serialized", expression: strings.Repeat("{a:@,b:@}|", 30) + "to_string(@)"},
		{name: "doubling chain, compared", expression: strings.Repeat("[@,@]|", 40) + "@ == @"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			start := time.Now()

			_, err := project(t.Context(), decode(t, `[1, 2, 3]`), tt.expression, 9, true)
			require.ErrorContains(t, err, "`select` is not supported as written: ")
			require.ErrorContains(t, err, "Examples: `[].{id:Id,name:Name}`")
			assert.Less(t, time.Since(start), 10*time.Second)
		})
	}

	// Ordinary projections of large responses are far from the limits.
	items := make([]string, 20_000)
	for i := range items {
		items[i] = `{"Id": 1, "Name": "n", "Type": 1, "URL": "u", "Status": 1, "Snapshots": [{"DockerVersion": "29"}], "metadata": {"name": "foo-1"}}`
	}

	largeText := "[" + strings.Join(items, ",") + "]"
	large := decode(t, largeText)

	for _, expression := range []string{
		"[].{id:Id,name:Name,type:Type,url:URL,status:Status,docker:Snapshots[0].DockerVersion}",
		"[?contains(metadata.name, 'foo')].{name:metadata.name,id:Id}",
		"sort_by(@, &Name)[0:10].Name",
		"length(@)",
	} {
		_, err := project(t.Context(), large, expression, len(largeText), true)
		require.NoError(t, err, expression)
	}

	// The length limit stays: it bounds what is parsed at all.
	_, err := project(t.Context(), large, strings.Repeat("a", maxSelectLength+1), len(largeText), true)
	require.EqualError(t, err, "`select` is longer than 10000 characters")

	// It counts characters, not bytes.
	_, err = project(t.Context(), large, `"`+strings.Repeat("é", maxSelectLength-2)+`"`, len(largeText), true)
	require.NoError(t, err)

	// A caller that is gone stops the evaluation.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = project(ctx, large, "[].{id:Id,name:Name}", len(largeText), true)
	require.ErrorIs(t, err, context.Canceled)
}

func TestShapeBody_hostileInput(t *testing.T) {
	t.Parallel()

	// A response of millions of small values, the worst case per byte: what
	// reads, counts, slices or filters it works, what would copy all of it
	// into new values meets the memory limit behind the subset.
	numbers := "[" + strings.TrimSuffix(strings.Repeat("1,", 1_000_000), ",") + "]"

	for expression, want := range map[string]string{
		"length(@)":               "1000000",
		"[0]":                     "1",
		"length([0:10])":          "10",
		"sum(@)":                  "1000000",
		"max(@)":                  "1",
		"[?@ > `1`]":              "[]",
		"[?@ == `2` || @ == `3`]": "[]",
		"length(reverse(@))":      "1000000",
	} {
		result, err := shapeBody(t.Context(), numbers, shapeOptions{subset: true, selectExpression: expression})
		require.NoError(t, err, expression)
		assert.Equal(t, want, result.text, expression)
	}

	for _, expression := range []string{"[*].{a:@}", "[*].[@,@,@]", "sort(@)", strings.Repeat("reverse(@)|", 20) + "length(@)"} {
		_, err := shapeBody(t.Context(), numbers, shapeOptions{subset: true, selectExpression: expression})
		require.ErrorContains(t, err, "`select` is too expensive to evaluate: expression exceeds the limit of ", expression)
	}

	// A response nested deeper than the decoder and the redaction should
	// follow is refused, with and without select.
	deep := strings.Repeat("[", 100_000) + strings.Repeat("]", 100_000)

	for _, expression := range []string{"", "[0]"} {
		_, err := shapeBody(t.Context(), deep, shapeOptions{subset: true, selectExpression: expression})
		require.ErrorContains(t, err, "nested more than 200 levels deep", expression)
		require.NotErrorIs(t, err, errNotJSON)
	}

	// A body that is not JSON at all is not measured: it is "not JSON", which
	// the callers pass through or refuse as before.
	binary := "\x00tar\x00" + strings.Repeat("[", 1000)

	_, err := shapeBody(t.Context(), binary, shapeOptions{subset: true})
	require.ErrorIs(t, err, errNotJSON)

	// Brackets inside strings are text, not nesting.
	result, err := shapeBody(t.Context(), `{"a": "`+strings.Repeat("[", 1000)+`", "b": "\"[[["}`, shapeOptions{subset: true, selectExpression: "b"})
	require.NoError(t, err)
	assert.Equal(t, `"\"[[["`, result.text)
}

func TestEncodeBounded(t *testing.T) {
	t.Parallel()

	value := decode(t, `{"b": [1, "two", null, true, {"c": 1.5}], "a": "é\"<"}`)

	text, partial := encodeBounded(value, 1000)
	assert.False(t, partial)
	assert.JSONEq(t, `{"a": "é\"<", "b": [1, "two", null, true, {"c": 1.5}]}`, text)
	assert.True(t, strings.HasPrefix(text, `{"a":`), "keys are sorted, the output is stable")

	text, partial = encodeBounded(value, 5)
	assert.True(t, partial)
	assert.Less(t, len(text), 40)
}

// Whatever the charges miss, an evaluation ends: it can hold the turn that
// all large responses share. Its own time limit has its own error, and is
// told apart from a caller that went away.
func TestProject_timeLimit(t *testing.T) {
	t.Parallel()

	items := "[" + strings.TrimSuffix(strings.Repeat(`{"Id": 1, "Name": "n"},`, 50_000), ",") + "]"
	data := decode(t, items)

	const expression = "[?Id == `2` || Name == 'x'].Name"

	// In time.
	result, err := projectWithin(t.Context(), data, expression, len(items), true, time.Minute)
	require.NoError(t, err)
	assert.Empty(t, result)

	// Out of time: the evaluation notices within a few thousand steps.
	start := time.Now()

	_, err = projectWithin(t.Context(), data, expression, len(items), true, time.Nanosecond)
	require.EqualError(t, err, "`select` took longer than 1ns to evaluate. Select fewer fields at once, or filter less")
	assert.Less(t, time.Since(start), time.Second)

	// The caller's own deadline or cancellation is passed on as it is.
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()

	_, err = projectWithin(expired, data, expression, len(items), true, time.Minute)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NotContains(t, err.Error(), "took longer")

	assert.Equal(t, 10*time.Second, maxSelectDuration)
}
