package mcp

import (
	"fmt"
	"strings"
)

const redactionSentinel = "[REDACTED]"

// credentialFields are response fields of the Portainer API that hold a
// credential and that an administrator can read: the key an edge agent joins
// with, the tokens of the public webhook routes and the unlock key of a
// Docker swarm. The join tokens of a swarm are covered by name as well.
var credentialFields = map[string]bool{"EdgeKey": true, "Webhook": true, "Token": true, "UnlockKey": true}

// redactOptions select what redactSecrets covers beyond the shapes it
// recognises by itself.
type redactOptions struct {
	// secretData marks a response of Portainer's own Secret operations, whose
	// objects carry the secret in a field named Data without saying that they
	// are Secrets.
	secretData bool
	// environmentOnly covers the values of environment variables and nothing
	// else, like portainer-mcp does.
	environmentOnly bool
}

// redactSecrets replaces secret values in a decoded JSON document, in place.
// It is driven by field names and covers:
//
//   - environment variables: a list under a key named env or envvars (any
//     case), as {name, value} objects or as KEY=VALUE strings;
//   - Kubernetes Secrets: the values of data and stringData of an object of
//     kind Secret and of the items of a SecretList, and the copy of them that
//     kubectl apply keeps in the last-applied-configuration annotation;
//   - the credential fields of the Portainer API listed in credentialFields.
//
// With environmentOnly only the first applies.
//
// Kubernetes valueFrom references and template defaults are not secrets and
// are kept. It does not look into ConfigMaps, Docker configs, stack files,
// Helm values, container labels and command lines, logs or anything that is
// not JSON.
//
// It runs before the projection, so that a select cannot read around it.
func redactSecrets(node any, options redactOptions) {
	switch value := node.(type) {
	case map[string]any:
		kind := ""
		if !options.environmentOnly {
			kind, _ = value["kind"].(string)
		}

		switch {
		case kind == "Secret":
			redactSecretObject(value)
		case options.secretData && !options.environmentOnly:
			if _, ok := value["Data"].(map[string]any); ok {
				redactMapValues(value["Data"])
				redactAppliedConfiguration(value["Annotations"])
			}
		}

		for key, child := range value {
			switch typed := child.(type) {
			case []any:
				if isEnvKey(key) {
					redactEnvList(typed)

					continue
				}

				if kind == "SecretList" && key == "items" {
					for _, item := range typed {
						if secret, ok := item.(map[string]any); ok {
							redactSecretObject(secret)
						}
					}

					continue
				}
			case map[string]any:
				// The tokens with which a node joins a Docker swarm.
				if key == "JoinTokens" && !options.environmentOnly {
					redactMapValues(typed)

					continue
				}
			case string:
				if credentialFields[key] && typed != "" && !options.environmentOnly {
					value[key] = redactionSentinel

					continue
				}
			}

			redactSecrets(child, options)
		}
	case []any:
		for _, child := range value {
			redactSecrets(child, options)
		}
	}
}

func isEnvKey(key string) bool {
	key = strings.ToLower(key)

	return key == "env" || key == "envvars"
}

func redactEnvList(items []any) {
	for i, item := range items {
		switch value := item.(type) {
		case map[string]any:
			for _, key := range []string{"value", "Value"} {
				if _, ok := value[key]; ok {
					value[key] = redactionSentinel

					break
				}
			}
		case string:
			// Everything after the first "=": Docker accepts any name, with
			// dots and dashes too.
			if name, _, found := strings.Cut(value, "="); found && name != "" {
				items[i] = name + "=" + redactionSentinel
			}
		}
	}
}

// appliedConfigurationAnnotation is where kubectl apply keeps a copy of the
// object it applied, the data of a Secret included.
const appliedConfigurationAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

// redactSecretObject redacts a Kubernetes Secret: its data, and the copy of
// it that kubectl apply leaves in an annotation.
func redactSecretObject(secret map[string]any) {
	redactMapValues(secret["data"])
	redactMapValues(secret["stringData"])

	if metadata, ok := secret["metadata"].(map[string]any); ok {
		redactAppliedConfiguration(metadata["annotations"])
	}
}

func redactAppliedConfiguration(node any) {
	if annotations, ok := node.(map[string]any); ok {
		if _, present := annotations[appliedConfigurationAnnotation]; present {
			annotations[appliedConfigurationAnnotation] = redactionSentinel
		}
	}
}

func redactMapValues(node any) {
	values, ok := node.(map[string]any)
	if !ok {
		return
	}

	for key := range values {
		values[key] = redactionSentinel
	}
}

// redactionHint reports how many redacted values are left in a response body.
// Counting the final body rather than what was redacted keeps the number equal
// to what the caller receives when a projection drops the redacted fields.
func redactionHint(body string) string {
	count := strings.Count(body, redactionSentinel)
	if count == 0 {
		return ""
	}

	return fmt.Sprintf("[%d secret value(s) redacted; an administrator can enable ExposeSecretValues in the Portainer MCP settings to disclose them]", count)
}
