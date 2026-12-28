package stacks

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	portainer "github.com/portainer/portainer/api"

	"github.com/stretchr/testify/require"
)

func TestWebhookVariables(t *testing.T) {
	t.Parallel()

	on := true
	open := &portainer.AutoUpdateSettings{WebhookVariables: []string{"IMAGE_TAG", "WEB_TAG"}}
	signed := &portainer.AutoUpdateSettings{WebhookVariables: open.WebhookVariables, WebhookSignature: &on}

	f := func(autoUpdate *portainer.AutoUpdateSettings, query, token string, expected map[string]string, status int) {
		t.Helper()

		r := httptest.NewRequest(http.MethodPost, "/stacks/webhooks/id?"+query, nil)
		if token != "" {
			r.Header.Set("X-Gitlab-Token", token)
		}

		variables, httpErr := webhookVariables(r, &portainer.Stack{Type: portainer.DockerComposeStack, AutoUpdate: autoUpdate})
		require.Equal(t, expected, variables)
		if status == 0 {
			require.Nil(t, httpErr)
		} else {
			require.NotNil(t, httpErr)
			require.Equal(t, status, httpErr.StatusCode)
		}
	}

	f(open, "", "", nil, 0)
	f(open, "IMAGE_TAG=1.2.3", "", map[string]string{"IMAGE_TAG": "1.2.3"}, 0)
	f(open, "IMAGE_TAG=main-3f2a&WEB_TAG=v2", "", map[string]string{"IMAGE_TAG": "main-3f2a", "WEB_TAG": "v2"}, 0)

	f(open, "PASSWORD=x", "", nil, http.StatusBadRequest)
	f(open, "image_tag=x", "", nil, http.StatusBadRequest)
	f(open, "IMAGE_TAG=", "", nil, http.StatusBadRequest)
	f(open, "IMAGE_TAG=a&IMAGE_TAG=b", "", nil, http.StatusBadRequest)
	f(open, "IMAGE_TAG="+strings.Repeat("a", 129), "", nil, http.StatusBadRequest)
	for _, value := range []string{"a%0APASSWORD=x", "a%0A", "$HOME", "a%20b", "'a'", "%22a%22", "a@sha256:00", "-a", "a/b"} {
		f(open, "IMAGE_TAG="+value, "", nil, http.StatusBadRequest)
	}

	// Without a list the query has no meaning
	f(&portainer.AutoUpdateSettings{}, "IMAGE_TAG=1", "", nil, 0)
	f(nil, "IMAGE_TAG=1", "", nil, 0)

	// The signature does not cover the query
	f(signed, "", "", nil, 0)
	f(signed, "IMAGE_TAG=1", "", nil, http.StatusForbidden)
	f(signed, "IMAGE_TAG=1", "checked-before", map[string]string{"IMAGE_TAG": "1"}, 0)

	r := httptest.NewRequest(http.MethodPost, "/stacks/webhooks/id?IMAGE_TAG=1", nil)
	_, httpErr := webhookVariables(r, &portainer.Stack{Type: portainer.KubernetesStack, AutoUpdate: open})
	require.NotNil(t, httpErr)
	require.Equal(t, http.StatusBadRequest, httpErr.StatusCode)
}
