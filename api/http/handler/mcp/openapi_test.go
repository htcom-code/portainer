package mcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/portainer/portainer/api/docs"

	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testSpec = `
openapi: 3.0.0
paths:
  /things/{id}:
    get:
      operationId: ThingInspect
      summary: Inspect a thing
      description: "Returns\ta thing."
      tags: [things]
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
        - {name: verbose, in: query, schema: {type: boolean}, description: More detail}
        - {name: ids, in: query, explode: false, schema: {type: array, items: {type: integer}}}
        - {name: X-Thing, in: header, schema: {type: string}}
        - {name: Authorization, in: header, schema: {type: string}}
        - {name: session, in: cookie, schema: {type: string}}
    put:
      operationId: ThingUpdate
      tags: [things]
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
        - {name: name, in: query, schema: {type: string}}
        - {name: select, in: query, schema: {type: string}}
      requestBody:
        content:
          application/json:
            schema: {$ref: '#/components/schemas/thingPayload'}
    delete:
      summary: Delete a thing!
      tags: [things]
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
  /things/{id}/parts/{name}:
    get:
      operationId: ThingPart
      tags: [things]
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
        - {name: name, in: path, required: true, schema: {type: string}}
  /settings:
    put:
      operationId: SettingsUpdate
      tags: [settings]
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                LogoURL: {type: string}
                EnableMCPServer: {type: boolean}
                MCPSettings: {type: object}
                AuthenticationMethod: {type: integer}
                InternalAuthSettings: {type: object}
                LDAPSettings: {type: object}
                OAuthSettings: {type: object}
                OAuthProviders: {type: array}
                InternalAuthPolicy: {type: string}
                UserSessionTimeout: {type: string}
                KubeconfigExpiry: {type: string}
  /kubernetes/config: {get: {operationId: GetKubernetesConfig, tags: [kubernetes]}}
  /users/{id}/tokens: {post: {operationId: UserGenerateAPIKey, tags: [users]}}
  /users/{id}/passwd: {put: {operationId: UserUpdatePassword, tags: [users]}}
  /users: {post: {operationId: UserCreate, tags: [users]}}
  /users/{id}:
    put:
      operationId: UserUpdate
      tags: [users]
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      requestBody:
        content:
          application/json:
            schema:
              type: object
              required: [Username, Password, NewPassword, Role]
              properties:
                Username: {type: string}
                Password: {type: string}
                NewPassword: {type: string}
                Role: {type: integer}
                UseCache: {type: boolean}
  /users/admin/init: {post: {operationId: UserAdminInit, tags: [users]}}
  /endpoints/global-key: {post: {operationId: EndpointCreateGlobalKey, tags: [endpoints]}}
  /stacks/webhooks/{webhookID}: {post: {operationId: WebhookInvoke, tags: [stacks]}}
  /webhooks/{id}: {post: {operationId: WebhookExecute, tags: [webhooks]}}
  /things:
    post:
      summary: Delete a thing
      tags: [things]
      requestBody:
        content:
          application/json:
            schema: {type: array, items: {type: string}}
    put:
      operationId: ThingUpload
      tags: [things]
      requestBody:
        content:
          multipart/form-data:
            schema: {type: object}
    get:
      operationId: ThingListOld
      deprecated: true
      tags: [things]
  /stacks/{id}:
    put:
      operationId: StackUpdate
      tags: [stacks]
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
        - {name: endpointId, in: query, schema: {type: integer}, description: optional upstream}
  /auth: {post: {operationId: AuthenticateUser, tags: [auth]}}
  /websocket/exec: {get: {summary: Exec, tags: [websocket]}}
  /endpoints/{id}/edge/status: {get: {operationId: EdgeStatus, tags: [edge_agent, endpoints]}}
  /backup: {post: {operationId: Backup, tags: [backup]}}
  /restore: {post: {operationId: Restore, tags: [backup]}}
  /system/upgrade: {post: {operationId: systemUpgrade, tags: [system]}}
  /kubernetes/{id}/namespaces: {put: {operationId: UpdateKubernetesNamespaceDeprecated, tags: [kubernetes]}}
components:
  schemas:
    thingPayload:
      type: object
      required: [name]
      properties:
        name: {type: string, example: demo}
        owner: {$ref: '#/components/schemas/owner'}
    owner:
      type: object
      x-internal: true
      properties:
        boss: {$ref: '#/components/schemas/owner'}
`

func operationsByID(t *testing.T, spec []byte, protected bool) map[string]*operation {
	t.Helper()

	operations, err := loadOperations(spec, protected)
	require.NoError(t, err)

	byID := make(map[string]*operation, len(operations))
	for i := range operations {
		require.NotContains(t, byID, operations[i].id, "tool names must be unique")
		byID[operations[i].id] = &operations[i]
	}

	return byID
}

func schemaOf(t *testing.T, op *operation) map[string]any {
	t.Helper()

	var schema map[string]any
	require.NoError(t, json.Unmarshal(op.schema, &schema))

	return schema
}

func TestLoadOperations_selectionAndNames(t *testing.T) {
	t.Parallel()

	operations := operationsByID(t, []byte(testSpec), true)

	names := make([]string, 0, len(operations))
	for name := range operations {
		names = append(names, name)
	}

	slices.Sort(names)

	// Dropped with the additional protection: the deprecated twin, the auth, websocket
	// and edge agent tags, backup, restore, upgrade, the excluded ID and every
	// operation that returns, mints or sets a credential. The two operations
	// without an ID are named after their summary; the second identical name
	// gets a suffix.
	assert.Equal(t, []string{"Delete_a_thing", "Delete_a_thing_2", "SettingsUpdate", "StackUpdate", "ThingInspect", "ThingPart", "ThingUpdate", "ThingUpload", "UserUpdate"}, names)

	// Neither is the password or the role of a user; a hidden field is not
	// required either.
	userUpdate := schemaOf(t, operations["UserUpdate"])
	assert.ElementsMatch(t, []string{"id", "Username", "UseCache", "select"}, mapKeys(userUpdate["properties"].(map[string]any)))
	assert.ElementsMatch(t, []any{"id", "Username"}, userUpdate["required"])

	// The settings of the MCP endpoint itself and of authentication are not
	// arguments of the settings tool.
	assert.ElementsMatch(t, []string{"LogoURL", "select"}, mapKeys(schemaOf(t, operations["SettingsUpdate"])["properties"].(map[string]any)))
	assert.Equal(t, "Returns a thing.", operations["ThingInspect"].description)
	assert.Equal(t, []string{"things"}, operations["ThingInspect"].tags)
}

func TestLoadOperations_inputSchema(t *testing.T) {
	t.Parallel()

	operations := operationsByID(t, []byte(testSpec), true)

	inspect := schemaOf(t, operations["ThingInspect"])
	properties := inspect["properties"].(map[string]any)

	// Path, query and header parameters; never a credential header or a cookie.
	assert.ElementsMatch(t, []string{"id", "verbose", "ids", "X-Thing", "select"}, mapKeys(properties))
	assert.Equal(t, []any{"id"}, inspect["required"])
	assert.Equal(t, "More detail", properties["verbose"].(map[string]any)["description"])
	assert.Equal(t, selectDescription+selectSubsetDescription, properties["select"].(map[string]any)["description"])

	// The body is flattened into the arguments. A parameter that has the name
	// of a body field, or of select, is the one that is renamed.
	update := schemaOf(t, operations["ThingUpdate"])
	properties = update["properties"].(map[string]any)

	assert.ElementsMatch(t, []string{"id", "name", "name__query", "owner", "select", "select__query"}, mapKeys(properties))
	assert.ElementsMatch(t, []any{"id", "name"}, update["required"])
	assert.NotContains(t, properties["name"], "example", "examples only cost tokens")
	assert.Equal(t, map[string]any{"$ref": "#/$defs/owner"}, properties["owner"])

	// Referenced schemas travel in $defs, including self references.
	defs := update["$defs"].(map[string]any)
	owner := defs["owner"].(map[string]any)
	assert.NotContains(t, owner, "x-internal")
	assert.Equal(t, map[string]any{"$ref": "#/$defs/owner"}, owner["properties"].(map[string]any)["boss"])
	assert.NotContains(t, defs, "thingPayload", "the flattened body schema itself is not needed")

	// A body that is not an object with fields is one argument: the body.
	whole := operations["Delete_a_thing"]
	assert.True(t, whole.wholeBody)
	assert.Equal(t, "array", schemaOf(t, whole)["properties"].(map[string]any)["body"].(map[string]any)["type"])
}

func TestLoadOperations_requiresEndpointIDOnStackUpdates(t *testing.T) {
	t.Parallel()

	schema := schemaOf(t, operationsByID(t, []byte(testSpec), true)["StackUpdate"])

	assert.ElementsMatch(t, []any{"id", "endpointId"}, schema["required"])
	assert.Equal(t, endpointIDDescription, schema["properties"].(map[string]any)["endpointId"].(map[string]any)["description"])
}

func TestLoadOperations_rejectsBrokenSpec(t *testing.T) {
	t.Parallel()

	for _, spec := range []string{"", "paths: {}", "paths: [", "paths: {/a: {post: {requestBody: {content: {text/plain: {}}}}}}"} {
		_, err := loadOperations([]byte(spec), false)
		require.Error(t, err, spec)
	}
}

// The invariants of the tool set generated from this repository's own
// specification. A change of the specification that breaks one of them needs
// a decision, not a silent change of the tools.
func TestGeneratedTools_embeddedSpecification(t *testing.T) {
	t.Parallel()

	operations := operationsByID(t, docs.OpenAPI, true)
	require.Greater(t, len(operations), 250)

	knownTags := map[string]bool{}

	for name, op := range operations {
		assert.Regexp(t, `^[A-Za-z0-9_]{1,56}$`, name)
		assert.NotContains(t, name, "_", "every operation is expected to have an operation ID")
		assert.NotEmpty(t, op.tags, name)
		assert.Contains(t, schemaOf(t, op)["properties"], selectArgument, name)

		for _, tag := range op.tags {
			knownTags[tag] = true

			assert.NotContains(t, excludedTags, tag, name)
		}
	}

	// Everything under /auth carries the auth tag and stays out, the OAuth
	// login redirect included.
	for name, op := range operations {
		assert.False(t, op.path == "/auth" || strings.HasPrefix(op.path, "/auth/"), "%s (%s) is an authentication route", name, op.path)
	}

	assert.Contains(t, string(docs.OpenAPI), "  /auth/oauth/login:\n")

	for _, name := range []string{"AuthenticateUser", "Logout", "Backup", "Restore", "systemUpgrade", "UpdateKubernetesNamespaceDeprecated"} {
		assert.NotContains(t, operations, name)
	}

	// No tool returns, mints or sets a credential, in any profile. Every name
	// in the list must still exist in the specification, or the list is stale.
	specification := string(docs.OpenAPI)

	for _, name := range credentialOperationIDs {
		assert.NotContains(t, operations, name)
		assert.Contains(t, specification, "operationId: "+name+"\n", "%s is no longer in the specification", name)
	}

	for name, op := range operations {
		for _, fragment := range []string{"/tokens", "/passwd", "/config", "global-key", "/admin/init"} {
			if strings.HasSuffix(op.path, fragment) {
				assert.Contains(t, []string{"UserGetAPIKeys"}, name, "%s %s looks like a credential operation; exclude it or allow it here with a reason", op.method, op.path)
			}
		}
	}

	settingsUpdate := schemaOf(t, operations["SettingsUpdate"])["properties"].(map[string]any)
	assert.Contains(t, settingsUpdate, "LogoURL")

	for _, operation := range []string{"SettingsUpdate", "UserUpdate"} {
		hidden := hiddenBodyProperties(operation, true)

		require.Contains(t, operations, operation)

		properties := schemaOf(t, operations[operation])["properties"].(map[string]any)

		for _, name := range hidden {
			assert.NotContains(t, properties, name, operation)
			assert.NotContains(t, stringSlice(schemaOf(t, operations[operation])["required"]), name, operation)
			assert.Contains(t, specification, "        "+name+":\n", "%s is no longer a field of %s", name, operation)
		}
	}

	assert.Contains(t, schemaOf(t, operations["UserUpdate"])["properties"], "Username")

	for _, name := range []string{"systemStatus", "EndpointList", "StackList", "dockerContainerRecreate", "EndpointGroupInspect", "WebhookUpdate", "GitOpsSourcesList"} {
		assert.Contains(t, operations, name)
	}

	// A name in these lists that the specification no longer has is stale.
	for _, name := range noEmptyBodyOperations {
		require.Contains(t, operations, name)
		assert.True(t, operations[name].jsonBody, name)
	}

	for _, name := range requiredEndpointIDOperations {
		require.Contains(t, operations, name)
		assert.Contains(t, schemaOf(t, operations[name])["required"], "endpointId", name)
	}

	// Every tag of a profile exists, apart from the two the specification
	// declares without operations in this edition and the withheld ones.
	for profile, tags := range tagProfiles {
		for _, tag := range tags {
			if tag == "status" || tag == "edge" || slices.Contains(protectedTags, tag) {
				continue
			}

			assert.True(t, knownTags[tag], "profile %s names the unknown tag %s", profile, tag)
		}
	}

	tools, err := toolsFromSpec(docs.OpenAPI, true)
	require.NoError(t, err)

	for _, tool := range tools {
		assert.Equal(t, isReadOnlyMethod(operations[tool.Name].method), tool.ReadOnly, tool.Name)
	}
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}

	return keys
}
