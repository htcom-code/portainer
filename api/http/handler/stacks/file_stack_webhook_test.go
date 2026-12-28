package stacks

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"

	"github.com/stretchr/testify/require"
)

const (
	testWebhookID  = "05de31a2-79fa-4644-9c12-faa67e5c49f0"
	otherWebhookID = "7f3a5d0c-5d0f-4c56-8f43-6a2a7a0a5b11"
)

func updateFileStack(t *testing.T, current *portainer.AutoUpdateSettings, payload map[string]any) (*portainer.Stack, *httperror.HandlerError) {
	t.Helper()

	payload["StackFileContent"] = "services:\n  web:\n    image: nginx:latest"
	stack := &portainer.Stack{
		ID:         1,
		Name:       "test-stack-1",
		EntryPoint: "docker-compose.yml",
		Type:       portainer.DockerComposeStack,
		AutoUpdate: current,
	}
	setup := setupUpdateStackInTxTest(t, stack, payload)
	require.NoError(t, setup.store.Stack().Create(&portainer.Stack{
		ID:         2,
		AutoUpdate: &portainer.AutoUpdateSettings{Webhook: otherWebhookID},
	}))

	var httpErr *httperror.HandlerError
	err := setup.store.UpdateTx(func(tx dataservices.DataStoreTx) error {
		if _, _, _, httpErr = setup.handler.updateStackInTx(tx, setup.req, setup.stack.ID, setup.endpoint.ID); httpErr != nil {
			return httpErr
		}

		return nil
	})
	if httpErr != nil {
		return nil, httpErr
	}
	require.NoError(t, err)

	updated, err := setup.store.Stack().Read(setup.stack.ID)
	require.NoError(t, err)

	return updated, nil
}

func TestUpdateFileStackWebhook(t *testing.T) {
	t.Parallel()

	signed := true
	current := func() *portainer.AutoUpdateSettings {
		return &portainer.AutoUpdateSettings{Webhook: testWebhookID, WebhookSignature: &signed, WebhookVariables: []string{"IMAGE_TAG"}}
	}

	t.Run("adds a webhook", func(t *testing.T) {
		stack, httpErr := updateFileStack(t, nil, map[string]any{"webhook": testWebhookID, "webhookSignature": true, "webhookVariables": []string{"IMAGE_TAG"}})
		require.Nil(t, httpErr)
		require.Equal(t, current(), stack.AutoUpdate)
	})

	t.Run("keeps the webhook when the update does not mention it", func(t *testing.T) {
		stack, httpErr := updateFileStack(t, current(), map[string]any{})
		require.Nil(t, httpErr)
		require.Equal(t, current(), stack.AutoUpdate)
	})

	t.Run("removes the webhook", func(t *testing.T) {
		stack, httpErr := updateFileStack(t, current(), map[string]any{"webhook": ""})
		require.Nil(t, httpErr)
		require.Nil(t, stack.AutoUpdate)
	})

	t.Run("refuses the webhook of another stack", func(t *testing.T) {
		_, httpErr := updateFileStack(t, current(), map[string]any{"webhook": otherWebhookID})
		require.NotNil(t, httpErr)
		require.Equal(t, http.StatusConflict, httpErr.StatusCode)
	})

	t.Run("refuses a variable name that is not valid", func(t *testing.T) {
		_, httpErr := updateFileStack(t, current(), map[string]any{"webhookVariables": []string{"IMAGE_TAG=x"}})
		require.NotNil(t, httpErr)
		require.Equal(t, http.StatusBadRequest, httpErr.StatusCode)
	})

	t.Run("refuses an ID that is not a UUID", func(t *testing.T) {
		_, httpErr := updateFileStack(t, nil, map[string]any{"webhook": "guess-me"})
		require.NotNil(t, httpErr)
		require.Equal(t, http.StatusBadRequest, httpErr.StatusCode)
	})
}

func TestUpdateFileStackWebhook_GitStackLosesItsWebhook(t *testing.T) {
	t.Parallel()

	handler := &Handler{}
	stack := &portainer.Stack{WorkflowID: 1, AutoUpdate: &portainer.AutoUpdateSettings{Webhook: testWebhookID}}

	require.Nil(t, handler.updateFileStackWebhook(nil, stack, fileStackWebhookPayload{}))
	require.Nil(t, stack.AutoUpdate)
}

func TestCreateFileStackPayloads_Webhook(t *testing.T) {
	t.Parallel()

	upload := func(webhook string) *http.Request {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		require.NoError(t, form.WriteField("Name", "stack"))
		require.NoError(t, form.WriteField("SwarmID", "swarm"))
		require.NoError(t, form.WriteField("Webhook", webhook))
		file, err := form.CreateFormFile("file", "docker-compose.yml")
		require.NoError(t, err)
		_, err = file.Write([]byte("services: {}"))
		require.NoError(t, err)
		require.NoError(t, form.Close())

		r := httptest.NewRequest(http.MethodPost, "/", &body)
		r.Header.Set("Content-Type", form.FormDataContentType())

		return r
	}

	compose, err := decodeRequestForm(upload(testWebhookID))
	require.NoError(t, err)
	require.Equal(t, testWebhookID, compose.Webhook)
	_, err = decodeRequestForm(upload("guess-me"))
	require.Error(t, err)

	var swarm swarmStackFromFileUploadPayload
	require.NoError(t, swarm.Validate(upload(testWebhookID)))
	require.Equal(t, testWebhookID, swarm.Webhook)
	require.Error(t, swarm.Validate(upload("guess-me")))

	require.Error(t, (&composeStackFromFileContentPayload{Name: "a", StackFileContent: "b", Webhook: "guess-me"}).Validate(nil))
	require.Error(t, (&swarmStackFromFileContentPayload{Name: "a", SwarmID: "s", StackFileContent: "b", Webhook: "guess-me"}).Validate(nil))
}
