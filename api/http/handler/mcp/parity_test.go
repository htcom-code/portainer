package mcp

import (
	"archive/tar"
	"bytes"
	_ "embed"
	"encoding/base64"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/docs"
	"github.com/portainer/portainer/api/http/inprocess"

	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// The operations that portainer-mcp 2.45.5 makes tools of, from its
// specification.
//
//go:embed testdata/portainer-mcp-2.45.5.json
var portainerMCPOperations []byte

// Whatever portainer-mcp offers and this edition has is offered here, under
// the same name, in the same profiles. Nothing is exempt: an operation that
// has to be left out needs the decision to change this test.
func TestParity_everyOperationOfPortainerMCP(t *testing.T) {
	t.Parallel()

	var reference []struct {
		Name  string   `json:"name"`
		Route string   `json:"route"`
		Tags  []string `json:"tags"`
	}

	require.NoError(t, json.Unmarshal(portainerMCPOperations, &reference))
	require.Len(t, reference, 473)

	var spec specDocument
	require.NoError(t, yaml.Unmarshal(docs.OpenAPI, &spec))

	offered := map[string]*operation{}

	operations := operationsByID(t, docs.OpenAPI, false)
	for _, op := range operations {
		offered[op.method+" "+op.path] = op
	}

	tags, _ := profileTags([]string{"BASE", "DOCKER", "KUBERNETES", "GITOPS", "EDGE", "ADMIN"}, nil)
	compared := 0

	for _, want := range reference {
		method, path, _ := strings.Cut(want.Route, " ")
		if _, exists := spec.Paths[path][strings.ToLower(method)]; !exists {
			continue // not an operation of this edition
		}

		compared++

		op := offered[want.Route]
		if !assert.NotNil(t, op, "%s (%s) is not offered", want.Name, want.Route) {
			continue
		}

		if want.Name != "" {
			assert.Equal(t, want.Name, op.id, want.Route)
		}

		for _, tag := range want.Tags {
			if slices.Contains(tags, tag) {
				assert.True(t, slices.ContainsFunc(op.tags, func(tag string) bool { return slices.Contains(tags, tag) }), "%s is in no profile", want.Name)
			}
		}
	}

	assert.Greater(t, compared, 280)
}

func openPipeline(api http.HandlerFunc, opts ...inprocess.Option) *pipeline {
	p := newPipeline(api, opts...)
	p.settings = portainer.DefaultMCPSettings()
	p.settings.DisableGuidance = true

	return p
}

func TestParity_proxyRequests(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		target    int
		arguments string
		wantPath  string
		wantQuery string
	}{
		{name: "process list with columns", arguments: `{"environment_id": 3, "path": "/containers/x/top", "query_params": {"ps_args": "-eo pid,args"}}`, wantPath: "/api/endpoints/3/docker/containers/x/top", wantQuery: "ps_args=-eo+pid%2Cargs"},
		{name: "file download", arguments: `{"environment_id": 3, "path": "/containers/x/archive", "query_params": {"path": "/etc/hosts"}}`, wantPath: "/api/endpoints/3/docker/containers/x/archive", wantQuery: "path=%2Fetc%2Fhosts"},
		{name: "export", arguments: `{"environment_id": 3, "path": "/containers/x/export"}`, wantPath: "/api/endpoints/3/docker/containers/x/export"},
		{name: "unlock key", arguments: `{"environment_id": 3, "path": "/swarm/unlockkey"}`, wantPath: "/api/endpoints/3/docker/swarm/unlockkey"},
		{name: "workload through the cluster", target: 1, arguments: `{"environment_id": 4, "path": "/api/v1/namespaces/d/pods/p/proxy/metrics"}`, wantPath: "/api/endpoints/4/kubernetes/api/v1/namespaces/d/pods/p/proxy/metrics"},
		{name: "watch with an end", target: 1, arguments: `{"environment_id": 4, "path": "/api/v1/pods", "query_params": {"watch": true, "timeoutSeconds": 5}}`, wantPath: "/api/endpoints/4/kubernetes/api/v1/pods", wantQuery: "timeoutSeconds=5&watch=true"},
		{name: "another representation", target: 1, arguments: `{"environment_id": 4, "path": "/api/v1/pods", "headers": {"Accept": "application/yaml"}}`, wantPath: "/api/endpoints/4/kubernetes/api/v1/pods"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := openPipeline(respond(http.StatusOK, "text/plain", "fine"))

			texts, isError := p.call(t, proxyTools(false, false)[tt.target], tt.arguments)
			require.False(t, isError, texts)
			assert.Equal(t, []string{"fine"}, texts)

			require.Len(t, p.received(), 1)
			assert.Equal(t, tt.wantPath, p.received()[0].URL.Path)
			assert.Equal(t, tt.wantQuery, p.received()[0].URL.RawQuery)
		})
	}
}

func TestParity_redactsEnvironmentVariablesOnly(t *testing.T) {
	t.Parallel()

	p := openPipeline(respond(http.StatusOK, "application/json", `{"kind": "Secret", "data": {"k": "djE="}, "Env": ["A=b"]}`))

	texts, isError := p.call(t, proxyTools(false, false)[1], `{"environment_id": 4, "path": "/api/v1/namespaces/d/secrets/s"}`)
	require.False(t, isError)
	assert.Contains(t, texts[0], `"k":"djE="`)
	assert.Contains(t, texts[0], `A=[REDACTED]`)
}

func TestParity_fullJMESPath(t *testing.T) {
	t.Parallel()

	p := openPipeline(respond(http.StatusOK, "application/json", `[{"Id": "abc", "Names": ["/a"], "State": "running"}, {"Id": "def", "Names": ["/b"], "State": "exited"}]`))

	for expression, want := range map[string]string{
		"[?contains(`[\"running\", \"paused\"]`, State)].Id": `["abc"]`,
		"map(&to_string(Names), @)":                          `["[\"/a\"]","[\"/b\"]"]`,
		"[].{i: Id, n: Names}[].[i, n[0]]":                   `[["abc","/a"],["def","/b"]]`,
		"not_null(missing, `[]`)":                            `[]`,
		"merge([0], `{\"x\": 1}`).x":                         `1`,
	} {
		arguments, err := json.Marshal(map[string]any{"environment_id": 1, "path": "/containers/json", "select": expression})
		require.NoError(t, err)

		texts, isError := p.call(t, proxyTools(false, false)[0], string(arguments))
		require.False(t, isError, "%s: %v", expression, texts)
		assert.JSONEq(t, want, texts[0], expression)
	}

	// An expression that multiplies meets the budget instead of the subset.
	_, err := project(t.Context(), decode(t, `[1, 2, 3]`), strings.Repeat("{a:@,b:@}|", 40)+"to_string(@)", 9, false)
	require.ErrorContains(t, err, "too expensive to evaluate")
}

func tarOf(t *testing.T, content map[string][]byte) []byte {
	t.Helper()

	var archive bytes.Buffer

	w := tar.NewWriter(&archive)

	for name, data := range content {
		require.NoError(t, w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o755, Size: int64(len(data))}))
		_, err := w.Write(data)
		require.NoError(t, err)
	}

	require.NoError(t, w.Close())

	return archive.Bytes()
}

func TestProxy_sendsFiles(t *testing.T) {
	t.Parallel()

	binary := []byte{0, 255, 1, 254}

	var (
		got         []byte
		contentType string
	)

	p := openPipeline(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		contentType = r.Header.Get("Content-Type")
	})
	tool := proxyTools(false, false)[0]

	arguments, err := json.Marshal(map[string]any{
		"environment_id": 1, "path": "/containers/x/archive", "method": "PUT", "query_params": map[string]any{"path": "/tmp"},
		"files": []map[string]any{
			{"path": "/a/run.sh", "content": "echo hi\n", "mode": "0755"},
			{"path": "b.bin", "content_base64": base64.StdEncoding.EncodeToString(binary)},
		},
	})
	require.NoError(t, err)

	texts, isError := p.call(t, tool, string(arguments))
	require.False(t, isError, texts)
	assert.Equal(t, "application/x-tar", contentType)

	listing, err := unpackFiles(got)
	require.NoError(t, err)
	assert.JSONEq(t, `[
		{"path": "a/run.sh", "size": 8, "mode": "0755", "content": "echo hi\n"},
		{"path": "b.bin", "size": 4, "mode": "0644", "content_base64": "AP8B/g=="}
	]`, string(listing))

	// An archive the client made itself arrives byte for byte, with the line
	// breaks of the base64 command in it.
	archive := tarOf(t, map[string][]byte{"c.bin": binary})
	encoded := base64.StdEncoding.EncodeToString(archive)
	arguments, err = json.Marshal(map[string]any{"environment_id": 1, "path": "/build", "method": "POST", "body_base64": encoded[:76] + "\n" + encoded[76:]})
	require.NoError(t, err)

	texts, isError = p.call(t, tool, string(arguments))
	require.False(t, isError, texts)
	assert.Equal(t, archive, got)
	assert.Equal(t, "application/x-tar", contentType)

	for arguments, want := range map[string]string{
		`{"environment_id": 1, "path": "/build", "method": "POST", "body": "x", "body_base64": "eA=="}`:      "give only one of body, body_base64 and files",
		`{"environment_id": 1, "path": "/build", "method": "POST", "body_base64": "%"}`:                      "body_base64 is not valid base64",
		`{"environment_id": 1, "path": "/build", "method": "POST", "files": []}`:                             "files is empty",
		`{"environment_id": 1, "path": "/build", "method": "POST", "files": [{"path": "/"}]}`:                "every file needs a path",
		`{"environment_id": 1, "path": "/build", "method": "POST", "files": [{"path": "a", "mode": "rwx"}]}`: "mode must be octal",
		`{"environment_id": 1, "path": "/images/json", "response_format": "hex"}`:                            "response_format must be one of",
	} {
		texts, isError = p.call(t, tool, arguments)
		require.True(t, isError, arguments)
		assert.Contains(t, texts[0], want)
	}
}

func TestProxy_returnsFiles(t *testing.T) {
	t.Parallel()

	archive := tarOf(t, map[string][]byte{"hosts": []byte("127.0.0.1 localhost\n")})
	p := openPipeline(respond(http.StatusOK, "application/x-tar", string(archive)))
	tool := proxyTools(false, false)[0]

	texts, isError := p.call(t, tool, `{"environment_id": 1, "path": "/containers/x/archive", "response_format": "files"}`)
	require.False(t, isError, texts)
	assert.JSONEq(t, `[{"path": "hosts", "size": 20, "mode": "0755", "content": "127.0.0.1 localhost\n"}]`, texts[0])

	for _, arguments := range []string{`{"environment_id": 1, "path": "/containers/x/archive", "response_format": "base64"}`, `{"environment_id": 1, "path": "/containers/x/archive"}`} {
		texts, isError = p.call(t, tool, arguments)
		require.False(t, isError, texts)
		assert.Equal(t, base64.StdEncoding.EncodeToString(archive), texts[0])
	}

	// Half a file is of no use.
	p.settings.MaxResponseCharacters = 1000
	texts, isError = p.call(t, tool, `{"environment_id": 1, "path": "/containers/x/archive"}`)
	require.True(t, isError)
	assert.Contains(t, texts[0], "download it from the same path of the Portainer API")

	// A JSON document is redacted whatever the format.
	p = openPipeline(respond(http.StatusOK, "application/json", `{"Env": ["A=secret"]}`))
	texts, isError = p.call(t, tool, `{"environment_id": 1, "path": "/containers/x/json", "response_format": "base64"}`)
	require.False(t, isError)
	assert.Contains(t, texts[0], "A=[REDACTED]")

	// The frame headers of a log are not text, the log is.
	p = openPipeline(respond(http.StatusOK, "application/vnd.docker.multiplexed-stream", "\x01\x00\x00\x00\x00\x00\x00\xffline\n"))
	texts, isError = p.call(t, tool, `{"environment_id": 1, "path": "/containers/x/logs"}`)
	require.False(t, isError)
	assert.Contains(t, texts[0], "line\n")
}

// A log that is larger than what a tool may hold is cut like any long
// response; a document that is cut is not a document.
func TestProxy_responseBeyondTheSizeLimit(t *testing.T) {
	t.Parallel()

	arguments := `{"environment_id": 1, "path": "/containers/x/logs"}`

	p := openPipeline(respond(http.StatusOK, "text/plain", strings.Repeat("x", 3000)), inprocess.WithMaxResponseBytes(2000))
	p.settings.MaxResponseCharacters = 1000

	texts, isError := p.call(t, proxyTools(false, false)[0], arguments)
	require.False(t, isError, texts)
	assert.True(t, strings.HasPrefix(texts[0], strings.Repeat("x", 1000)+"\n\n[truncated: response was more than 2000 chars, capped at 1000."), texts[0])

	p = openPipeline(respond(http.StatusOK, "application/json", `["`+strings.Repeat("x", 3000)+`"]`), inprocess.WithMaxResponseBytes(2000))

	texts, isError = p.call(t, proxyTools(false, false)[0], arguments)
	require.True(t, isError)
	assert.Contains(t, texts[0], "the response is larger than")
}

func TestBuildRequest_multipart(t *testing.T) {
	t.Parallel()

	operations := operationsByID(t, docs.OpenAPI, false)
	op := operations["StackCreateDockerStandaloneFile"]

	properties := schemaOf(t, op)["properties"].(map[string]any)
	for _, name := range []string{"Name", "Env", "file", "file_base64", "file_filename", "endpointId"} {
		assert.Contains(t, properties, name)
	}

	parse := func(req *inprocess.Request) *http.Request {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/", bytes.NewReader(req.Body))
		require.NoError(t, err)
		r.Header = req.Header
		require.NoError(t, r.ParseMultipartForm(1<<20))

		return r
	}

	req, err := op.buildRequest(rawArguments(t, `{"endpointId": 3, "Name": "web", "Env": [{"name": "A", "value": "b"}], "file": "services: {}\n", "file_filename": "compose.yml"}`))
	require.NoError(t, err)
	assert.Equal(t, "3", req.Query.Get("endpointId"))

	r := parse(req)
	assert.Equal(t, "web", r.FormValue("Name"))
	assert.JSONEq(t, `[{"name": "A", "value": "b"}]`, r.FormValue("Env"))

	f, header, err := r.FormFile("file")
	require.NoError(t, err)
	content, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "services: {}\n", string(content))
	assert.Equal(t, "compose.yml", header.Filename)

	// A required file can be given either way, and has to be given.
	upload := operations["UploadTLS"]

	req, err = upload.buildRequest(rawArguments(t, `{"certificate": "ca", "folder": "f", "file_base64": "AP8="}`))
	require.NoError(t, err)
	f, _, err = parse(req).FormFile("file")
	require.NoError(t, err)
	content, err = io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, []byte{0, 255}, content)

	_, err = upload.buildRequest(rawArguments(t, `{"certificate": "ca", "folder": "f"}`))
	require.EqualError(t, err, "missing required argument(s): file")
	_, err = upload.buildRequest(rawArguments(t, `{"certificate": "ca", "folder": "f", "file": "a", "file_base64": "YQ=="}`))
	require.EqualError(t, err, "give either file or file_base64, not both")
}

// A tool that reads carries on without an argument it does not have, and says
// so. A change is refused.
func TestParity_unknownArguments(t *testing.T) {
	t.Parallel()

	tools, err := generatedTools(false)
	require.NoError(t, err)

	p := newPipeline(respond(http.StatusOK, "application/json", `[{"Id": 1}]`))
	p.settings = portainer.DefaultMCPSettings()
	p.settings.DisableGuidance = true

	find := func(name string) Tool {
		i := slices.IndexFunc(tools, func(tool Tool) bool { return tool.Name == name })
		require.GreaterOrEqual(t, i, 0, name)

		return tools[i]
	}

	texts, isError := p.call(t, find("EndpointList"), `{"nameFilter": "local", "limit": 1}`)
	require.False(t, isError, texts)
	require.Len(t, texts, 2)
	assert.JSONEq(t, `[{"Id": 1}]`, texts[0])
	assert.Equal(t, "[unknown argument(s): nameFilter ignored: the result does not take them into account]", texts[1])
	require.Len(t, p.received(), 1)
	assert.Equal(t, "limit=1", p.received()[0].URL.RawQuery)

	texts, isError = p.call(t, find("StackDelete"), `{"id": 1, "endpointId": 1, "volumes": true}`)
	require.True(t, isError)
	assert.Equal(t, []string{"Invalid arguments: unknown argument(s): volumes"}, texts)
	assert.Len(t, p.received(), 1)
}

// An operation that the specification generator skips has no tool: a blank line
// between the annotation and the function is enough for that.
func TestParity_everyAnnotatedRouteIsInTheSpecification(t *testing.T) {
	t.Parallel()

	var spec struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	require.NoError(t, yaml.Unmarshal(docs.OpenAPI, &spec))

	annotation := regexp.MustCompile(`(?m)^// @router (/\S*) \[(\w+)\]`)
	found := 0

	err := filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}

		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		for _, match := range annotation.FindAllStringSubmatch(string(source), -1) {
			found++

			assert.Contains(t, spec.Paths[match[1]], strings.ToLower(match[2]), "%s: %s", path, match[1])
		}

		return nil
	})
	require.NoError(t, err)
	assert.Greater(t, found, 250)
}
