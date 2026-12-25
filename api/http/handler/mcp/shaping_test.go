package mcp

import (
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
		got, err := project(data, tt.expression)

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
			options:  shapeOptions{selectExpression: "Env[0].value"},
			want:     `"[REDACTED]"`,
			wantHint: "[1 secret value(s) redacted; an administrator can enable ExposeSecretValues in the Portainer MCP settings to disclose them]",
		},
		{
			name:    "no hint when the projection drops every redacted value",
			body:    stack,
			options: shapeOptions{selectExpression: "{id:Id,name:Name}"},
			want:    `{"id":4,"name":"web"}`,
		},
		{
			name:    "exposes the values when allowed",
			body:    stack,
			options: shapeOptions{exposeSecretValues: true, selectExpression: "Env[0].value"},
			want:    `"s3cret"`,
		},
		{
			name:    "exposed and no select: the body is returned untouched",
			body:    `{"a" :  1}`,
			options: shapeOptions{exposeSecretValues: true},
			want:    `{"a" :  1}`,
		},
		{
			name:    "unwraps a result envelope around a list",
			body:    `{"result": [{"Id": 1}, {"Id": 2}]}`,
			options: shapeOptions{selectExpression: "[].Id", unwrapResult: true},
			want:    `[1,2]`,
		},
		{
			name:     "redacts inside an unwrapped envelope",
			body:     `{"result": [{"Env": ["A=1"]}]}`,
			options:  shapeOptions{unwrapResult: true},
			want:     `[{"Env":["A=[REDACTED]"]}]`,
			wantHint: "[1 secret value(s) redacted; an administrator can enable ExposeSecretValues in the Portainer MCP settings to disclose them]",
		},
		{
			name:    "an object with more than the result key is not an envelope",
			body:    `{"result": [1], "total": 1}`,
			options: shapeOptions{selectExpression: "total", unwrapResult: true},
			want:    `1`,
		},
		{
			name:    "the proxies do not unwrap",
			body:    `{"result": [1]}`,
			options: shapeOptions{selectExpression: "result[0]"},
			want:    `1`,
		},
		{name: "list root", body: `[{"Id": 1}]`, options: shapeOptions{selectExpression: "[0].Id"}, want: `1`},
		{name: "not JSON", body: "plain text", wantErr: errNotJSON},
		{name: "not JSON with select", body: "plain text", options: shapeOptions{selectExpression: "a"}, wantErr: errNotJSON},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := shapeBody(tt.body, tt.options)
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

	_, err := shapeBody(stack, shapeOptions{selectExpression: "["})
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

	assert.Equal(t, 50_000, maxResponseCharacters)
}

// A select must not be able to exhaust the server. The expressions below are
// refused from their text alone, before anything is evaluated.
func TestCheckSelect(t *testing.T) {
	t.Parallel()

	const megabyte = 1 << 20

	tests := []struct {
		name       string
		expression string
		bodySize   int
		wantErr    string
	}{
		{name: "plain path", expression: "metadata.name", bodySize: 10 * megabyte},
		{name: "list projection with a hash", expression: "[].{id:Id,name:Name,type:Type,url:URL}", bodySize: 3 * megabyte},
		{name: "the projection the pod proxy description gives", expression: "items[].{name:metadata.name,ns:metadata.namespace,phase:status.phase,node:spec.nodeName}", bodySize: 5 * megabyte},
		{name: "filter with a function", expression: "[?contains(metadata.name, 'foo')].{name:metadata.name,phase:status.phase}", bodySize: 4 * megabyte},
		{name: "commas inside literals do not count", expression: "[?Name == 'a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p'] | [?Labels.\"x,y,z\" == `[1,2,3,4,5,6,7,8]`]", bodySize: 10 * megabyte},
		{name: "a few stages on a small response", expression: strings.Repeat("[@,@]|", 9) + "[@,@]", bodySize: 100},
		{
			// Thirty doublings of a hundred bytes are a hundred gigabytes.
			name:       "doubling chain",
			expression: strings.Repeat("[@,@]|", 30) + "[@,@]",
			bodySize:   100,
			wantErr:    "`select` is too complex for a response of 100 bytes",
		},
		{name: "doubling chain without the current node", expression: strings.Repeat("[[*],[*]]|[]|", 30) + "[]", bodySize: 100, wantErr: "too complex"},
		{name: "doubling with hashes", expression: strings.Repeat("{a:@,b:@}|", 30) + "@", bodySize: 100, wantErr: "too complex"},
		{name: "doubling by escaping", expression: strings.Repeat("to_string(", 30) + "@" + strings.Repeat(")", 30), bodySize: 100, wantErr: "too complex"},
		{name: "a wide hash on a very large response", expression: "[].{a:A,b:B,c:C,d:D,e:E,f:F,g:G,h:H,i:I,j:J,k:K,l:L}", bodySize: 10 * megabyte, wantErr: "could repeat the data more than 3 times"},
		{name: "too long", expression: strings.Repeat("a", maxSelectLength+1), wantErr: "`select` is longer than 2000 characters"},
		{name: "length counts characters", expression: strings.Repeat("é", maxSelectLength)},
		{name: "nested too deeply", expression: strings.Repeat("[", 33), wantErr: "`select` nests brackets more than 32 deep"},
		{name: "unbalanced brackets are left to the parser", expression: "a]})"},
	}

	for _, tt := range tests {
		err := checkSelect(tt.expression, tt.bodySize)
		if tt.wantErr == "" {
			require.NoError(t, err, tt.name)
		} else {
			require.ErrorContains(t, err, tt.wantErr, tt.name)
		}
	}
}

func TestShapeBody_hostileInput(t *testing.T) {
	t.Parallel()

	// Fails at once, and never allocates what the expression asks for.
	start := time.Now()

	_, err := shapeBody("1", shapeOptions{selectExpression: strings.Repeat("[@,@]|", 30) + "[@,@]"})
	require.ErrorContains(t, err, "too complex")
	assert.Less(t, time.Since(start), time.Second)

	// What the limit does allow stays small: the serialized result of a
	// shared value is never produced past the output bound.
	const stages = 14

	body := `"` + strings.Repeat("x", 1000) + `"`

	result, err := shapeBody(body, shapeOptions{selectExpression: strings.Repeat("[@,@]|", stages) + "[@,@]"})
	require.NoError(t, err)
	assert.True(t, result.partial, "2^15 copies of a kilobyte are cut at the output bound")
	assert.Less(t, len(result.text), maxShapedBytes+2000)

	// A response nested deeper than the decoder and the redaction should
	// follow is refused, with and without select.
	deep := strings.Repeat("[", 100_000) + strings.Repeat("]", 100_000)

	for _, expression := range []string{"", "[0]"} {
		_, err = shapeBody(deep, shapeOptions{selectExpression: expression})
		require.ErrorContains(t, err, "nested more than 200 levels deep", expression)
		require.NotErrorIs(t, err, errNotJSON)
	}

	// Brackets inside strings are text, not nesting.
	result, err = shapeBody(`{"a": "`+strings.Repeat("[", 1000)+`", "b": "\"[[["}`, shapeOptions{selectExpression: "b"})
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
