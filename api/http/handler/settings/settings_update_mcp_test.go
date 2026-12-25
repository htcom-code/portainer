package settings

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/portainer/portainer/api/http/handler/mcp"
	"github.com/portainer/portainer/api/http/inprocess"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// harmlessSettingsFields are the fields of the settings update that a caller
// of the MCP endpoint may change when writes are allowed. Every other field
// must be in mcp.ProtectedSettingsFields.
var harmlessSettingsFields = []string{
	// The logo shown in the UI.
	"LogoURL",
	// Labels whose containers the UI hides: presentation only.
	"BlackListedLabels",
	// How often environments are snapshotted.
	"SnapshotInterval",
	// Whether the UI hides the stack, form or web editor ways of deploying.
	"GlobalDeploymentOptions",
	// How often edge agents poll.
	"EdgeAgentCheckinInterval",
}

// A new field of the settings update has to be classified: either a caller of
// the MCP endpoint may change it, or it is protected. Without this test a new
// authentication setting would silently become writable through the
// SettingsUpdate tool.
func TestSettingsUpdatePayload_everyFieldIsClassifiedForMCP(t *testing.T) {
	t.Parallel()

	payload := reflect.TypeFor[settingsUpdatePayload]()

	var fields []string

	for field := range payload.Fields() {
		name := field.Name
		fields = append(fields, name)

		protected := slices.Contains(mcp.ProtectedSettingsFields, name)
		harmless := slices.Contains(harmlessSettingsFields, name)

		assert.NotEqual(t, protected, harmless,
			"settings field %s must be in exactly one of mcp.ProtectedSettingsFields (not changeable through the MCP endpoint) and harmlessSettingsFields", name)
	}

	// A name in either list that is no longer a field is stale.
	for _, name := range slices.Concat(mcp.ProtectedSettingsFields, harmlessSettingsFields) {
		assert.Contains(t, fields, name)
	}
}

// Every protected field is refused when the request comes through the
// in-process dispatcher, whatever value it carries, and nothing is stored.
func TestSettingsUpdate_protectedFieldsAreRefusedInProcess(t *testing.T) {
	t.Parallel()

	handler, dataStore := newSettingsTestHandler(t)

	dispatcher := inprocess.NewDispatcher()
	dispatcher.Bind(http.StripPrefix("/api", httperror.LoggerHandler(handler.settingsUpdate)))

	before := storedSettings(t, dataStore)
	payload := reflect.TypeFor[settingsUpdatePayload]()

	for _, name := range mcp.ProtectedSettingsFields {
		field, ok := payload.FieldByName(name)
		require.True(t, ok, name)

		// A value of the field's own type, set: a pointer to a zero value, or
		// an empty list.
		var value any

		switch field.Type.Kind() {
		case reflect.Pointer:
			value = reflect.New(field.Type.Elem()).Interface()
		case reflect.Slice:
			value = reflect.MakeSlice(field.Type, 0, 0).Interface()
		default:
			t.Fatalf("field %s has kind %s: a set value cannot be told from an absent one", name, field.Type.Kind())
		}

		body, err := json.Marshal(map[string]any{name: value})
		require.NoError(t, err)

		resp, err := dispatcher.Do(t.Context(), &inprocess.Request{
			Method:     http.MethodPut,
			Path:       "/settings",
			Body:       body,
			Credential: inprocess.APIKeyCredential("ptr_test"),
		})
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "%s: %s", name, resp.Body)
		assert.Contains(t, string(resp.Body), "The setting "+name+" cannot be changed through the MCP endpoint")
	}

	assert.Equal(t, before, storedSettings(t, dataStore))

	// A harmless field goes through, also in-process.
	resp, err := dispatcher.Do(t.Context(), &inprocess.Request{
		Method:     http.MethodPut,
		Path:       "/settings",
		Body:       []byte(`{"LogoURL": "https://example.com/logo.png"}`),
		Credential: inprocess.APIKeyCredential("ptr_test"),
	})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(resp.Body))
	assert.Equal(t, "https://example.com/logo.png", storedSettings(t, dataStore).LogoURL)

	// The same protected field sent to the API directly is accepted.
	_, status := update(t, handler, `{"MCPSettings": {"EnableProxy": true}, "InternalAuthPolicy": "everyone", "TrustOnFirstConnect": true}`)
	require.Equal(t, http.StatusOK, status)
	assert.True(t, storedSettings(t, dataStore).MCPSettings.EnableProxy)
}
