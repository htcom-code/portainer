package mcp

import (
	"testing"

	"github.com/segmentio/encoding/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedactEnvValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		opts redactOptions
		in   string
		want string
	}{
		{
			name: "name and value objects (stack env)",
			in:   `{"Env": [{"name": "A", "value": "1"}, {"name": "B", "value": "2"}]}`,
			want: `{"Env": [{"name": "A", "value": "[REDACTED]"}, {"name": "B", "value": "[REDACTED]"}]}`,
		},
		{
			name: "KEY=VALUE strings (Docker container config)",
			in:   `{"Config": {"Env": ["PATH=/usr/bin", "TOKEN=a=b", "_X=1"]}}`,
			want: `{"Config": {"Env": ["PATH=[REDACTED]", "TOKEN=[REDACTED]", "_X=[REDACTED]"]}}`,
		},
		{
			name: "Kubernetes container env keeps valueFrom references",
			in:   `{"spec": {"containers": [{"env": [{"name": "A", "value": "1"}, {"name": "B", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}]}]}}`,
			want: `{"spec": {"containers": [{"env": [{"name": "A", "value": "[REDACTED]"}, {"name": "B", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}]}]}}`,
		},
		{
			name: "EnvVars with capitalised fields",
			in:   `{"EnvVars": [{"Name": "A", "Value": "1"}]}`,
			want: `{"EnvVars": [{"Name": "A", "Value": "[REDACTED]"}]}`,
		},
		{
			name: "the key is matched in any case",
			in:   `{"ENV": ["A=1"], "envVars": [{"name": "B", "value": "2"}]}`,
			want: `{"ENV": ["A=[REDACTED]"], "envVars": [{"name": "B", "value": "[REDACTED]"}]}`,
		},
		{
			name: "nested Swarm task spec",
			in:   `[{"Spec": {"TaskTemplate": {"ContainerSpec": {"Env": ["A=1"]}}}}]`,
			want: `[{"Spec": {"TaskTemplate": {"ContainerSpec": {"Env": ["A=[REDACTED]"]}}}}]`,
		},
		{
			name: "list at the root",
			in:   `[{"Env": ["A=1"]}, {"Env": ["B=2"]}]`,
			want: `[{"Env": ["A=[REDACTED]"]}, {"Env": ["B=[REDACTED]"]}]`,
		},
		{
			// A template variable is a placeholder shown in the UI, not a secret.
			name: "template variables keep their default",
			in:   `{"env": [{"name": "A", "label": "Port", "default": "8080"}]}`,
			want: `{"env": [{"name": "A", "label": "Port", "default": "8080"}]}`,
		},
		{
			name: "similar keys and other shapes are left alone",
			in:   `{"environment_id": 3, "Environment": ["A=1"], "env": "A=1", "Env": [1, null, "no equals sign", "=x"]}`,
			want: `{"environment_id": 3, "Environment": ["A=1"], "env": "A=1", "Env": [1, null, "no equals sign", "=x"]}`,
		},
		{
			// Docker accepts any name: everything after the first "=" goes.
			name: "env names with dots, dashes and digits",
			in:   `{"Env": ["spring.datasource.password=x", "MY-TOKEN=x", "1PASS=x", "A=b=c"]}`,
			want: `{"Env": ["spring.datasource.password=[REDACTED]", "MY-TOKEN=[REDACTED]", "1PASS=[REDACTED]", "A=[REDACTED]"]}`,
		},
		{
			name: "Kubernetes Secret",
			in:   `{"kind": "Secret", "metadata": {"name": "web"}, "type": "Opaque", "data": {"token": "aHVudGVyMg==", "user": "YQ=="}, "stringData": {"plain": "hunter2"}}`,
			want: `{"kind": "Secret", "metadata": {"name": "web"}, "type": "Opaque", "data": {"token": "[REDACTED]", "user": "[REDACTED]"}, "stringData": {"plain": "[REDACTED]"}}`,
		},
		{
			// The items of a list carry no kind of their own.
			name: "Kubernetes SecretList",
			in:   `{"kind": "SecretList", "items": [{"metadata": {"name": "a"}, "data": {"k": "djE="}}, {"metadata": {"name": "b"}, "stringData": {"k": "v"}}, {"metadata": {"name": "empty"}}]}`,
			want: `{"kind": "SecretList", "items": [{"metadata": {"name": "a"}, "data": {"k": "[REDACTED]"}}, {"metadata": {"name": "b"}, "stringData": {"k": "[REDACTED]"}}, {"metadata": {"name": "empty"}}]}`,
		},
		{
			name: "a Secret inside another document",
			in:   `{"items": [{"kind": "Secret", "data": {"k": "djE="}}, {"kind": "Pod", "data": {"k": "kept"}}]}`,
			want: `{"items": [{"kind": "Secret", "data": {"k": "[REDACTED]"}}, {"kind": "Pod", "data": {"k": "kept"}}]}`,
		},
		{
			// kubectl apply keeps a copy of what it applied, data included.
			name: "the last-applied-configuration annotation of a Secret",
			in:   `{"kind": "Secret", "metadata": {"name": "web", "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"token\":\"aHVudGVyMg==\"}}", "team": "web"}}, "data": {"token": "aHVudGVyMg=="}}`,
			want: `{"kind": "Secret", "metadata": {"name": "web", "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "[REDACTED]", "team": "web"}}, "data": {"token": "[REDACTED]"}}`,
		},
		{
			name: "the same annotation in a SecretList",
			in:   `{"kind": "SecretList", "items": [{"metadata": {"annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{}"}}, "data": {"k": "djE="}}]}`,
			want: `{"kind": "SecretList", "items": [{"metadata": {"annotations": {"kubectl.kubernetes.io/last-applied-configuration": "[REDACTED]"}}, "data": {"k": "[REDACTED]"}}]}`,
		},
		{
			name: "the same annotation in Portainer's own Secret shape",
			opts: redactOptions{secretData: true},
			in:   `{"Name": "web", "Annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{}", "team": "web"}, "Data": {"token": "aHVudGVyMg=="}}`,
			want: `{"Name": "web", "Annotations": {"kubectl.kubernetes.io/last-applied-configuration": "[REDACTED]", "team": "web"}, "Data": {"token": "[REDACTED]"}}`,
		},
		{
			// Of any other object it is configuration, not a secret.
			name: "the annotation of a Deployment is kept",
			in:   `{"kind": "Deployment", "metadata": {"annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{\"spec\":{}}"}}}`,
			want: `{"kind": "Deployment", "metadata": {"annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{\"spec\":{}}"}}}`,
		},
		{
			// Not covered, and said so in the setting and the guide.
			name: "ConfigMaps are not redacted",
			in:   `{"kind": "ConfigMap", "data": {"app.properties": "password=x"}, "items": [{"data": {"k": "v"}}]}`,
			want: `{"kind": "ConfigMap", "data": {"app.properties": "password=x"}, "items": [{"data": {"k": "v"}}]}`,
		},
		{
			name: "Portainer's own Secret shape, when the operation says so",
			opts: redactOptions{secretData: true},
			in:   `[{"Name": "web", "SecretType": "Opaque", "Data": {"token": "aHVudGVyMg=="}, "Labels": {"app": "web"}}]`,
			want: `[{"Name": "web", "SecretType": "Opaque", "Data": {"token": "[REDACTED]"}, "Labels": {"app": "web"}}]`,
		},
		{
			name: "the same shape from any other operation is a ConfigMap",
			in:   `[{"Name": "web", "Data": {"app.properties": "a=b"}}]`,
			want: `[{"Name": "web", "Data": {"app.properties": "a=b"}}]`,
		},
		{
			name: "Docker swarm join tokens and unlock key",
			in:   `{"ID": "abc", "JoinTokens": {"Worker": "SWMTKN-1-w", "Manager": "SWMTKN-1-m"}, "UnlockKey": "SWMKEY-1-k", "Spec": {"Name": "default"}}`,
			want: `{"ID": "abc", "JoinTokens": {"Worker": "[REDACTED]", "Manager": "[REDACTED]"}, "UnlockKey": "[REDACTED]", "Spec": {"Name": "default"}}`,
		},
		{
			name: "credential fields of the Portainer API",
			in:   `{"Id": 3, "EdgeKey": "aHR0cHM6Ly9wb3J0YWluZXI=", "AutoUpdate": {"Interval": "5m", "Webhook": "0d8e9c4a"}, "webhooks": [{"Id": 1, "Token": "5a3b"}], "TokenCount": 2, "Webhook": "", "Token": 7}`,
			want: `{"Id": 3, "EdgeKey": "[REDACTED]", "AutoUpdate": {"Interval": "5m", "Webhook": "[REDACTED]"}, "webhooks": [{"Id": 1, "Token": "[REDACTED]"}], "TokenCount": 2, "Webhook": "", "Token": 7}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var data any
			require.NoError(t, json.Unmarshal([]byte(tt.in), &data))

			redactSecrets(data, tt.opts)

			got, err := json.Marshal(data)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(got))
		})
	}
}

func TestRedactionHint(t *testing.T) {
	t.Parallel()

	assert.Empty(t, redactionHint(`{"a": 1}`))
	assert.Equal(t,
		"[2 secret value(s) redacted; an administrator can enable ExposeSecretValues in the Portainer MCP settings to disclose them]",
		redactionHint(`["A=[REDACTED]", "B=[REDACTED]"]`))
}
