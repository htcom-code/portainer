package stacks

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"

	portainer "github.com/portainer/portainer/api"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
)

// imageTagPattern is the grammar of an image tag. It leaves out everything that has a
// meaning in an environment file or a Compose file, such as quotes, dollar signs and
// line breaks.
var imageTagPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

// webhookVariables returns the variables that a call to the webhook of stack sets. Only
// the variables that the stack lists may be set. A webhook without a list ignores the
// query, as callers may send one of their own.
func webhookVariables(r *http.Request, stack *portainer.Stack) (map[string]string, *httperror.HandlerError) {
	query := r.URL.Query()
	if len(query) == 0 || stack.AutoUpdate == nil || len(stack.AutoUpdate.WebhookVariables) == 0 {
		return nil, nil
	}

	if stack.Type == portainer.KubernetesStack {
		return nil, httperror.BadRequest("Webhook call refused", errors.New("a Kubernetes stack has no variables"))
	}

	// The signature covers the body only. Somebody who recorded a call could send it
	// again with another tag.
	if requiresWebhookSignature(stack.AutoUpdate) && r.Header.Get("X-Gitlab-Token") == "" {
		return nil, httperror.Forbidden("Webhook call refused", errors.New("a call that sets variables has to send the secret in X-Gitlab-Token, as a signature does not cover the URL"))
	}

	variables := make(map[string]string, len(query))
	for name, values := range query {
		if !slices.Contains(stack.AutoUpdate.WebhookVariables, name) {
			return nil, httperror.BadRequest("Webhook call refused", fmt.Errorf("the webhook may not set the variable %q", name))
		}

		if len(values) != 1 || !imageTagPattern.MatchString(values[0]) {
			return nil, httperror.BadRequest("Webhook call refused", fmt.Errorf("the value of the variable %q is not a valid image tag", name))
		}

		variables[name] = values[0]
	}

	return variables, nil
}
