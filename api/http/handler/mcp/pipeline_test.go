package mcp

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/api/http/security"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pipeline runs tool calls through callTool against a stand-in for the API.
type pipeline struct {
	handler  *Handler
	settings portainer.MCPSettings

	mu       sync.Mutex
	requests []*http.Request
}

// received returns the requests that reached the API so far.
func (p *pipeline) received() []*http.Request {
	p.mu.Lock()
	defer p.mu.Unlock()

	return slices.Clone(p.requests)
}

func newPipeline(api http.HandlerFunc, opts ...inprocess.Option) *pipeline {
	p := &pipeline{settings: portainer.MCPSettings{DisableGuidance: true}}

	dispatcher := inprocess.NewDispatcher(opts...)
	dispatcher.Bind(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.requests = append(p.requests, r)
		p.mu.Unlock()

		api(w, r)
	}))

	p.handler = &Handler{dispatcher: dispatcher, gate: newGuidanceGate(guidanceTTL, time.Now)}

	return p
}

func (p *pipeline) call(t *testing.T, tool Tool, arguments string) (texts []string, isError bool) {
	t.Helper()

	ctx := context.WithValue(t.Context(), callContextKey{}, callInfo{
		credential: inprocess.APIKeyCredential("ptr_test"),
		user:       "user:1",
		remoteAddr: "192.0.2.1:1",
		settings:   p.settings,
	})

	result := p.handler.callTool(ctx, &tool, json.RawMessage(arguments))

	for _, content := range result.Content {
		text, ok := content.(*mcpsdk.TextContent)
		require.True(t, ok)

		texts = append(texts, text.Text)
	}

	return texts, result.IsError
}

func respond(status int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}

		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func operationTool(method, path string) Tool {
	return Tool{
		Name:     "ThingList",
		ReadOnly: isReadOnlyMethod(method),
		Request: func(map[string]json.RawMessage) (*inprocess.Request, error) {
			return &inprocess.Request{Method: method, Path: path}, nil
		},
	}
}

func dockerProxy(readOnly bool) Tool { return proxyTools(readOnly)[0] }

func TestCallTool_operationResults(t *testing.T) {
	t.Parallel()

	const hint = "[1 secret value(s) redacted; an administrator can enable ExposeSecretValues in the Portainer MCP settings to disclose them]"

	tests := []struct {
		name      string
		api       http.HandlerFunc
		arguments string
		expose    bool
		want      []string
		wantError bool
	}{
		{name: "JSON object", api: respond(200, "application/json", `{"Id": 1, "Name": "a"}`), arguments: `{}`, want: []string{`{"Id":1,"Name":"a"}`}},
		{name: "select on a list", api: respond(200, "application/json", `[{"Id": 1}, {"Id": 2}]`), arguments: `{"select": "[].Id"}`, want: []string{`[1,2]`}},
		{name: "env values are redacted and counted in a second item", api: respond(200, "application/json", `{"Env": ["A=1"]}`), arguments: `{}`, want: []string{`{"Env":["A=[REDACTED]"]}`, hint}},
		{name: "select cannot read around the redaction", api: respond(200, "application/json", `{"Env": ["A=1"]}`), arguments: `{"select": "Env[0]"}`, want: []string{`"A=[REDACTED]"`, hint}},
		{name: "env values are returned when the setting allows it", api: respond(200, "application/json", `{"Env": ["A=1"]}`), arguments: `{"select": "Env[0]"}`, expose: true, want: []string{`"A=1"`}},
		{name: "exposed and no select: body as sent", api: respond(200, "application/json", `{"Env":  ["A=1"]}`), arguments: `{}`, expose: true, want: []string{`{"Env":  ["A=1"]}`}},
		{name: "text without select is passed through", api: respond(200, "text/plain", "line 1\nline 2"), arguments: `{}`, want: []string{"line 1\nline 2"}},
		{name: "text with select is an error", api: respond(200, "text/plain", "line 1"), arguments: `{"select": "a"}`, want: []string{"response was not JSON; cannot apply `select`: "}, wantError: true},
		{name: "empty body", api: respond(204, "", ""), arguments: `{}`, want: []string{"HTTP 204 No Content (empty response body)"}},
		{name: "empty body with select", api: respond(200, "", ""), arguments: `{"select": "a"}`, want: []string{"HTTP 200 OK (empty response body)"}},
		{name: "invalid select", api: respond(200, "application/json", `{}`), arguments: `{"select": "["}`, want: []string{`invalid JMESPath expression "["`}, wantError: true},
		{name: "API error with a JSON body", api: respond(403, "application/json", `{"message":"Access denied","details":"Unauthorized"}`), arguments: `{}`, want: []string{`HTTP error 403: Forbidden - {"details":"Unauthorized","message":"Access denied"}`}, wantError: true},
		{name: "API error with a text body", api: respond(408, "text/plain", "Request timed out while waiting for the backup process to finish"), arguments: `{}`, want: []string{"HTTP error 408: Request Timeout - Request timed out while waiting for the backup process to finish"}, wantError: true},
		{name: "API error bodies are not projected", api: respond(500, "application/json", `{"message":"boom"}`), arguments: `{"select": "message"}`, want: []string{`HTTP error 500: Internal Server Error - {"message":"boom"}`}, wantError: true},
		{name: "a redirect is not a result", api: respond(301, "text/html", "<a href=\"/api/things/\">Moved Permanently</a>"), arguments: `{}`, want: []string{"HTTP error 301: Moved Permanently - <a href="}, wantError: true},
		{name: "secret values in an error body are redacted", api: respond(500, "application/json", `{"message":"deploy failed","Env":["TOKEN=x"]}`), arguments: `{}`, want: []string{`HTTP error 500: Internal Server Error - {"Env":["TOKEN=[REDACTED]"],"message":"deploy failed"}`}, wantError: true},
		{name: "arguments are not an object", api: respond(200, "", ""), arguments: `[1]`, want: []string{"Invalid arguments: expected a JSON object"}, wantError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := newPipeline(tt.api)
			p.settings.ExposeSecretValues = tt.expose

			texts, isError := p.call(t, operationTool(http.MethodGet, "/things"), tt.arguments)
			require.Equal(t, tt.wantError, isError, texts)
			require.Len(t, texts, len(tt.want))

			for i, want := range tt.want {
				if tt.wantError {
					assert.True(t, strings.HasPrefix(texts[i], want), texts[i])
				} else {
					assert.Equal(t, want, texts[i])
				}
			}
		})
	}
}

func TestCallTool_proxyResults(t *testing.T) {
	t.Parallel()

	const containers = `[{"Id": "abc", "Names": ["/web"], "Config": {"Env": ["TOKEN=x"]}}]`

	tests := []struct {
		name      string
		api       http.HandlerFunc
		arguments string
		expose    bool
		want      string
		wantError bool
	}{
		{name: "select", api: respond(200, "application/json", containers), arguments: `{"environment_id": 3, "path": "/containers/json", "select": "[].{id:Id,name:Names[0]}"}`, want: `[{"id":"abc","name":"/web"}]`},
		{
			// For the proxies the count is appended to the same text.
			name: "redaction", api: respond(200, "application/json", containers), arguments: `{"environment_id": 3, "path": "/containers/json", "select": "[0].Config.Env"}`,
			want: `["TOKEN=[REDACTED]"]` + "\n\n[1 secret value(s) redacted; an administrator can enable ExposeSecretValues in the Portainer MCP settings to disclose them]",
		},
		{name: "exposed", api: respond(200, "application/json", containers), arguments: `{"environment_id": 3, "path": "/containers/json", "select": "[0].Config.Env[0]"}`, expose: true, want: `"TOKEN=x"`},
		{name: "text is passed through even with select", api: respond(200, "text/plain", "log line"), arguments: `{"environment_id": 3, "path": "/containers/abc/logs", "select": "a"}`, want: "log line"},
		{name: "empty body", api: respond(204, "", ""), arguments: `{"environment_id": 3, "path": "/containers/abc/start", "method": "POST"}`, want: "HTTP 204 No Content (empty response body)"},
		{
			name: "upstream error", api: respond(404, "application/json", `{"message":"No such container: abc"}`), arguments: `{"environment_id": 3, "path": "/containers/abc/json"}`,
			want: `docker API request failed (HTTP 404) for GET /containers/abc/json: {"message":"No such container: abc"}`, wantError: true,
		},
		{
			name: "long upstream error is cut at 2,000 characters", api: respond(500, "text/plain", strings.Repeat("é", 5000)), arguments: `{"environment_id": 3, "path": "/x", "method": "post"}`,
			want: "docker API request failed (HTTP 500) for POST /x: " + strings.Repeat("é", 2000-len("docker API request failed (HTTP 500) for POST /x: ")), wantError: true,
		},
		{name: "invalid input never reaches the API", api: func(http.ResponseWriter, *http.Request) { panic("called") }, arguments: `{"environment_id": 3, "path": "/a/../b"}`, want: "path must not contain '.' or '..' segments", wantError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := newPipeline(tt.api)
			p.settings.ExposeSecretValues = tt.expose

			texts, isError := p.call(t, dockerProxy(false), tt.arguments)
			require.Equal(t, tt.wantError, isError, texts)
			require.Equal(t, []string{tt.want}, texts)
		})
	}

	// What reaches the API: the environment proxy route, the caller's own
	// credential and nothing the caller may not set.
	p := newPipeline(respond(200, "application/json", `{}`))

	_, isError := p.call(t, dockerProxy(false), `{"environment_id": 3, "path": "/containers/create", "method": "post", "query_params": {"name": "web"}, "body": {"Image": "nginx"}}`)
	require.False(t, isError)
	require.Len(t, p.received(), 1)

	got := p.received()[0]
	assert.Equal(t, http.MethodPost, got.Method)
	assert.Equal(t, "/api/endpoints/3/docker/containers/create?name=web", got.RequestURI)
	assert.Equal(t, "application/json", got.Header.Get("Content-Type"))
	assert.Equal(t, "ptr_test", got.Header.Get(portainer.APIKeyHeader))
	assert.Equal(t, "192.0.2.1:1", got.RemoteAddr)

	// Read-only mode stops a write before it is sent.
	p = newPipeline(func(http.ResponseWriter, *http.Request) { panic("called") })

	texts, isError := p.call(t, dockerProxy(true), `{"environment_id": 3, "path": "/containers/abc", "method": "DELETE"}`)
	require.True(t, isError)
	assert.Equal(t, []string{"only GET requests are allowed in read-only mode"}, texts)
}

// Errors are not subject to the response cap, so their bodies are cut short:
// a deployment error can echo megabytes of upstream output.
func TestCallTool_errorBodiesAreBounded(t *testing.T) {
	t.Parallel()

	p := newPipeline(respond(500, "text/plain", strings.Repeat("é", 5_000_000)))

	texts, isError := p.call(t, operationTool(http.MethodPost, "/stacks"), `{}`)
	require.True(t, isError)
	// The body is cut at 2,000 characters, and so is the error as a whole.
	assert.True(t, strings.HasPrefix(texts[0], "HTTP error 500: Internal Server Error - ééé"))
	assert.Equal(t, 2000, utf8.RuneCountInString(texts[0]))

	p = newPipeline(respond(400, "application/json", `{"message":"`+strings.Repeat("x", 100_000)+`"}`))

	texts, isError = p.call(t, operationTool(http.MethodPost, "/stacks"), `{}`)
	require.True(t, isError)
	assert.Len(t, texts[0], 2000)
}

// The SDK runs tool handlers outside the server's panic handling: a panic in
// one must become an error for that call, not the end of the process.
func TestCallTool_recoversFromPanic(t *testing.T) {
	t.Parallel()

	p := newPipeline(respond(200, "application/json", `{}`))

	tool := Tool{
		Name: "Broken",
		Request: func(map[string]json.RawMessage) (*inprocess.Request, error) {
			panic("broken tool")
		},
	}

	texts, isError := p.call(t, tool, `{}`)
	require.True(t, isError)
	assert.Equal(t, []string{"Internal error while running the tool; see the Portainer logs"}, texts)

	// A hostile select is an ordinary error of the call.
	texts, isError = p.call(t, operationTool(http.MethodGet, "/things"), `{"select": "`+strings.Repeat("[@,@]|", 30)+`[@,@]`+strings.Repeat("[]", 30)+`"}`)
	require.True(t, isError)
	assert.Contains(t, texts[0], "`select` is not supported as written: a multi-select list or hash cannot be applied to the result of another one")

	texts, isError = p.call(t, dockerProxy(true), `{"environment_id": 1, "path": "/info", "select": "`+strings.Repeat("a", 2001)+`"}`)
	require.True(t, isError)
	assert.Equal(t, []string{"`select` is longer than 2000 characters"}, texts)
}

func TestCallTool_responseCap(t *testing.T) {
	t.Parallel()

	big := `["` + strings.Repeat("x", maxResponseCharacters) + `"]`

	p := newPipeline(respond(200, "application/json", big))

	texts, isError := p.call(t, operationTool(http.MethodGet, "/things"), `{}`)
	require.False(t, isError)
	require.Len(t, texts, 1)
	assert.True(t, strings.HasPrefix(texts[0], big[:maxResponseCharacters]))
	assert.Contains(t, texts[0], fmt.Sprintf("\n\n[truncated: response was %d chars, capped at 50000. Retry with a JMESPath `select`", len(big)))

	// The way out the hint names: a projection brings it under the cap.
	texts, _ = p.call(t, operationTool(http.MethodGet, "/things"), `{"select": "length(@)"}`)
	assert.Equal(t, []string{"1"}, texts)

	texts, _ = p.call(t, dockerProxy(false), `{"environment_id": 1, "path": "/x"}`)
	assert.Contains(t, texts[0], "[truncated: response was ")

	// The guide is longer than nothing but must never be cut: select, the
	// way around the cap, does nothing for it.
	require.Greater(t, len(guide), 20_000)

	long := guidanceTool()
	long.local = func() string { return strings.Repeat("g", maxResponseCharacters+1) }

	texts, isError = p.call(t, long, `{"select": "ignored"}`)
	require.False(t, isError)
	assert.Len(t, texts[0], maxResponseCharacters+1)

	texts, _ = p.call(t, guidanceTool(), `{}`)
	assert.Equal(t, []string{guide}, texts)
}

func TestCallTool_guidanceGate(t *testing.T) {
	t.Parallel()

	p := newPipeline(respond(200, "application/json", `{"ok": true}`))
	p.settings.DisableGuidance = false

	tool := operationTool(http.MethodPost, "/things")

	// The first call is answered with the guide and is not executed.
	texts, isError := p.call(t, tool, `{}`)
	require.False(t, isError, "a bounce is a normal result, not an error")
	assert.Equal(t, []string{tollNotice("ThingList")}, texts)
	assert.Greater(t, len(texts[0]), len(guide), "the guide in a bounce is never capped")
	assert.Empty(t, p.received(), "the bounced call must not reach the API")

	texts, _ = p.call(t, tool, `{}`)
	assert.Equal(t, []string{`{"ok":true}`}, texts)
	assert.Len(t, p.received(), 1)

	// The switch: no gate at all.
	p = newPipeline(respond(200, "application/json", `{"ok": true}`))

	texts, _ = p.call(t, tool, `{}`)
	assert.Equal(t, []string{`{"ok":true}`}, texts)

	// Fetching the guide first is the other way through.
	p = newPipeline(respond(200, "application/json", `{"ok": true}`))
	p.settings.DisableGuidance = false

	texts, _ = p.call(t, guidanceTool(), `{}`)
	assert.Equal(t, []string{guide}, texts)

	texts, _ = p.call(t, tool, `{}`)
	assert.Equal(t, []string{`{"ok":true}`}, texts)
}

func TestCallTool_timeout(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	p := newPipeline(func(http.ResponseWriter, *http.Request) { <-release }, inprocess.WithTimeout(50*time.Millisecond))

	const want = "Tool '%s' timed out waiting for Portainer (no response after 0.05s). The request may still have completed server-side — " +
		"Portainer keeps processing after the client gives up. If this was a write, verify current state first (e.g. StackList after a stack create) " +
		"instead of retrying blindly; a blind retry can create duplicates."

	texts, isError := p.call(t, operationTool(http.MethodPost, "/stacks"), `{}`)
	require.True(t, isError)
	assert.Equal(t, []string{fmt.Sprintf(want, "ThingList")}, texts)

	texts, isError = p.call(t, dockerProxy(false), `{"environment_id": 1, "path": "/containers/create", "method": "POST"}`)
	require.True(t, isError)
	assert.Equal(t, []string{fmt.Sprintf(want, "docker_proxy")}, texts)

	// Any other failure to get a response keeps its own text.
	p = newPipeline(respond(200, "", strings.Repeat("x", 100)), inprocess.WithMaxResponseBytes(10))

	texts, isError = p.call(t, operationTool(http.MethodGet, "/things"), `{}`)
	require.True(t, isError)
	assert.True(t, strings.HasPrefix(texts[0], "Request error: "), texts[0])
	assert.NotContains(t, texts[0], "timed out")
}

// The calls in progress are bounded, per caller and in total: each can hold
// megabytes while it runs. A call beyond a limit is refused at once and holds
// nothing.
func TestCallLimiter(t *testing.T) {
	t.Parallel()

	limiter := newCallLimiter(2, 3)

	releaseA1, err := limiter.acquire("a")
	require.NoError(t, err)

	releaseA2, err := limiter.acquire("a")
	require.NoError(t, err)

	_, err = limiter.acquire("a")
	require.EqualError(t, err, "Too many tool calls in progress for this caller (limit 2); wait for one to finish, then try again")

	releaseB, err := limiter.acquire("b")
	require.NoError(t, err)

	_, err = limiter.acquire("c")
	require.EqualError(t, err, "Too many tool calls in progress on this server (limit 3); try again shortly")

	releaseA1()
	releaseA1() // freeing twice frees once

	releaseC, err := limiter.acquire("c")
	require.NoError(t, err)

	_, err = limiter.acquire("b")
	require.ErrorContains(t, err, "on this server")

	releaseA2()
	releaseB()
	releaseC()

	assert.Zero(t, limiter.inFlight)
	assert.Empty(t, limiter.byCaller, "callers that are done leave nothing behind")

	// Not limiting is spelled nil.
	release, err := (*callLimiter)(nil).acquire("a")
	require.NoError(t, err)
	release()

	assert.Equal(t, 3, maxCallsPerCaller)
	assert.Equal(t, 8, maxCallsInProgress)
}

func TestCallTool_concurrencyLimit(t *testing.T) {
	t.Parallel()

	started := make(chan struct{}, 8)
	release := make(chan struct{})

	p := newPipeline(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release

		_, _ = w.Write([]byte(`{"ok": true}`))
	})
	p.handler.limiter = newCallLimiter(2, 8)

	tool := operationTool(http.MethodGet, "/things")

	var wg sync.WaitGroup

	for range 2 {
		wg.Go(func() {
			texts, isError := p.call(t, tool, `{}`)
			assert.False(t, isError, texts)
		})
	}

	<-started
	<-started

	// The third call of the same caller is refused without reaching the API.
	texts, isError := p.call(t, tool, `{}`)
	require.True(t, isError)
	assert.Equal(t, []string{"Too many tool calls in progress for this caller (limit 2); wait for one to finish, then try again"}, texts)
	assert.Len(t, p.received(), 2)

	// The guide is always served.
	texts, isError = p.call(t, guidanceTool(), `{}`)
	require.False(t, isError)
	assert.Equal(t, []string{guide}, texts)

	close(release)
	wg.Wait()

	// Slots are free again, also after a call that failed or panicked.
	texts, isError = p.call(t, tool, `{}`)
	require.False(t, isError, texts)

	broken := Tool{Name: "Broken", Request: func(map[string]json.RawMessage) (*inprocess.Request, error) { panic("broken tool") }}

	for range 5 {
		_, isError = p.call(t, broken, `{}`)
		require.True(t, isError)
	}

	assert.Zero(t, p.handler.limiter.inFlight)
}

// Large responses are shaped one at a time in the whole process: a decoded
// response takes many times its size. A call whose turn has not come holds
// its body and nothing else, and gives up when its request ends.
func TestHandler_largeResponsesAreShapedOneAtATime(t *testing.T) {
	t.Parallel()

	large := `["` + strings.Repeat("x", largeBodyBytes) + `"]`

	p := newPipeline(respond(200, "application/json", large))
	p.handler.largeShaping = make(chan struct{}, 1)

	tool := operationTool(http.MethodGet, "/things")

	// Someone else is shaping a large response.
	p.handler.largeShaping <- struct{}{}

	done := make(chan []string, 1)

	callContext := context.WithValue(t.Context(), callContextKey{}, callInfo{credential: inprocess.APIKeyCredential("ptr_test"), user: "user:1", settings: p.settings})

	go func() {
		result := p.handler.callTool(callContext, &tool, json.RawMessage(`{"select": "length(@)"}`))

		var texts []string

		for _, content := range result.Content {
			if text, ok := content.(*mcpsdk.TextContent); ok {
				texts = append(texts, text.Text)
			}
		}

		done <- texts
	}()

	select {
	case texts := <-done:
		t.Fatalf("the call did not wait for its turn: %v", texts)
	case <-time.After(200 * time.Millisecond):
	}

	// A small response does not wait for anyone.
	small := newPipeline(respond(200, "application/json", `{"ok": true}`))
	small.handler.largeShaping = p.handler.largeShaping

	texts, isError := small.call(t, tool, `{}`)
	require.False(t, isError)
	assert.Equal(t, []string{`{"ok":true}`}, texts)

	// Neither does a large one that is passed through as it is.
	exposed := newPipeline(respond(200, "application/json", large))
	exposed.handler.largeShaping = p.handler.largeShaping
	exposed.settings.ExposeSecretValues = true

	texts, isError = exposed.call(t, tool, `{}`)
	require.False(t, isError)
	assert.True(t, strings.HasPrefix(texts[0], `["xxxx`))
	assert.Contains(t, texts[0], "[truncated: response was ")

	// A waiting call whose request ends gives up, and takes no turn with it.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// A second call of the same user does not queue behind the first.
	_, err := p.handler.shape(t.Context(), "user:1", large, shapeOptions{})
	require.EqualError(t, err, "Another large response of yours is still being processed; wait for that call to finish, then try again")

	// Another user waits, gives up when its request ends, and leaves no trace.
	_, err = p.handler.shape(ctx, "user:2", large, shapeOptions{})
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorContains(t, err, "gave up waiting to process a large response")
	assert.Len(t, p.handler.largeShaping, 1, "only the first holder is still there")

	// The turn comes when the holder is done, and is given back afterwards.
	<-p.handler.largeShaping

	select {
	case texts := <-done:
		assert.Equal(t, []string{"1"}, texts)
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting call was never served")
	}

	assert.Empty(t, p.handler.largeShaping, "the slot is free again")

	// Also after a shaping that failed.
	assert.Empty(t, p.handler.waitingLarge, "nobody is waiting any more")

	_, err = p.handler.shape(t.Context(), "user:1", large, shapeOptions{selectExpression: "["})
	require.Error(t, err)
	assert.Empty(t, p.handler.largeShaping)
}

// Every tool error is bounded, whatever produced it.
func TestErrorResult_isBounded(t *testing.T) {
	t.Parallel()

	result := errorResult(strings.Repeat("é", 10_000))
	require.True(t, result.IsError)

	text, ok := result.Content[0].(*mcpsdk.TextContent)
	require.True(t, ok)
	assert.Equal(t, 2000, utf8.RuneCountInString(text.Text))

	assert.Equal(t, "short", errorResult("short").Content[0].(*mcpsdk.TextContent).Text)
}

// Limits are counted per user, not per API key: a user can create keys.
func TestWithCaller_identifiesTheUser(t *testing.T) {
	t.Parallel()

	var got callInfo

	handler := withCaller(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = callFromContext(r.Context())
	}))

	userOf := func(apiKey string, tokenData *portainer.TokenData) string {
		r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		r.Header.Set(portainer.APIKeyHeader, apiKey)

		if tokenData != nil {
			r = r.WithContext(security.StoreTokenData(r, tokenData))
		}

		handler.ServeHTTP(httptest.NewRecorder(), r)

		return got.user
	}

	bob := &portainer.TokenData{ID: 2, Username: "bob"}

	assert.Equal(t, "user:2", userOf("ptr_first", bob))
	assert.Equal(t, "user:2", userOf("ptr_second", bob), "a second key of the same user is the same caller")
	assert.Equal(t, "user:1", userOf("ptr_first", &portainer.TokenData{ID: 1, Username: "admin"}))
	assert.NotEqual(t, got.credential, inprocess.APIKeyCredential("ptr_second"))

	// Without an authenticated user there is still something to count by.
	assert.Equal(t, inprocess.APIKeyCredential("ptr_first").Fingerprint(), userOf("ptr_first", nil))

	// Two keys of one user share the slots.
	limiter := newCallLimiter(maxCallsPerCaller, maxCallsInProgress)

	for _, key := range []string{"ptr_first", "ptr_second", "ptr_first"} {
		_, err := limiter.acquire(userOf(key, bob))
		require.NoError(t, err)
	}

	_, err := limiter.acquire(userOf("ptr_third", bob))
	require.ErrorContains(t, err, "Too many tool calls in progress for this caller (limit 3)")

	_, err = limiter.acquire(userOf("ptr_admin", &portainer.TokenData{ID: 1}))
	require.NoError(t, err, "another user still has slots")
}
