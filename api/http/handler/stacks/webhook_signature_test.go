package stacks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/api/internal/testhelpers"
	pkgtesthelpers "github.com/portainer/portainer/pkg/testhelpers"

	"github.com/stretchr/testify/require"
)

func TestWebhookInvoke_Signature(t *testing.T) {
	t.Parallel()

	_, store := datastore.MustNewTestStore(t, true, true)

	addOfflineEnvironment(t, store)

	signed, unsigned := newGuidString(t), newGuidString(t)
	required := true
	require.NoError(t, store.StackService.Create(&portainer.Stack{ID: 1, EndpointID: 1, CreatedBy: "author", AutoUpdate: &portainer.AutoUpdateSettings{Webhook: signed, WebhookSignature: &required}}))
	require.NoError(t, store.StackService.Create(&portainer.Stack{ID: 2, EndpointID: 1, CreatedBy: "author", AutoUpdate: &portainer.AutoUpdateSettings{Webhook: unsigned}}))

	h := NewHandler(testhelpers.NewTestRequestBouncer(), nil)
	h.DataStore = store
	h.SignatureService = pkgtesthelpers.NewSignatureService(t)

	secret, err := h.webhookSecret(signed)
	require.NoError(t, err)
	otherSecret, err := h.webhookSecret(unsigned)
	require.NoError(t, err)
	require.NotEqual(t, secret, otherSecret)

	const body = `{"ref":"refs/heads/main"}`

	f := func(webhookID, header, value string, status int) {
		t.Helper()

		r := httptest.NewRequest(http.MethodPost, "/stacks/webhooks/"+webhookID, strings.NewReader(body))
		if header != "" {
			r.Header.Set(header, value)
		}

		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		require.Equal(t, status, w.Code)
	}

	sign := func(key, message string) string {
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(message))

		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	f(signed, "X-Hub-Signature-256", sign(secret, body), http.StatusNoContent)
	f(strings.ToUpper(signed), "X-Hub-Signature-256", sign(secret, body), http.StatusNoContent)
	f(signed, "X-Gitlab-Token", secret, http.StatusNoContent)

	f(signed, "", "", http.StatusForbidden)
	f(signed, "X-Hub-Signature-256", sign(secret, "another body"), http.StatusForbidden)
	f(signed, "X-Hub-Signature-256", sign(otherSecret, body), http.StatusForbidden)
	f(signed, "X-Hub-Signature-256", strings.TrimPrefix(sign(secret, body), "sha256="), http.StatusForbidden)
	f(signed, "X-Hub-Signature-256", "sha256=", http.StatusForbidden)
	f(signed, "X-Hub-Signature-256", "sha256=zz", http.StatusForbidden)
	f(signed, "X-Gitlab-Token", otherSecret, http.StatusForbidden)

	// Not asked for
	f(unsigned, "", "", http.StatusNoContent)
	f(unsigned, "X-Gitlab-Token", "wrong", http.StatusNoContent)

	// Without a key nothing is let through
	h.SignatureService = nil
	f(signed, "X-Gitlab-Token", secret, http.StatusInternalServerError)
}

func TestKeepWebhookOptions(t *testing.T) {
	t.Parallel()

	on, off := true, false

	f := func(current, updated *portainer.AutoUpdateSettings, expected bool) {
		t.Helper()

		keepWebhookOptions(current, updated)
		require.Equal(t, expected, requiresWebhookSignature(updated))
	}

	f(&portainer.AutoUpdateSettings{WebhookSignature: &on}, &portainer.AutoUpdateSettings{}, true)
	f(&portainer.AutoUpdateSettings{WebhookSignature: &on}, &portainer.AutoUpdateSettings{WebhookSignature: &off}, false)
	f(&portainer.AutoUpdateSettings{}, &portainer.AutoUpdateSettings{}, false)
	f(nil, &portainer.AutoUpdateSettings{WebhookSignature: &on}, true)
	f(&portainer.AutoUpdateSettings{WebhookSignature: &on}, nil, false)

	variables := []string{"IMAGE_TAG"}
	current := &portainer.AutoUpdateSettings{WebhookVariables: variables}

	updated := &portainer.AutoUpdateSettings{}
	keepWebhookOptions(current, updated)
	require.Equal(t, variables, updated.WebhookVariables)

	updated = &portainer.AutoUpdateSettings{WebhookVariables: []string{}}
	keepWebhookOptions(current, updated)
	require.Empty(t, updated.WebhookVariables)
}
