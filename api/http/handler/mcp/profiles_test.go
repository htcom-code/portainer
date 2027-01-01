package mcp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProfileTags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		profiles []string
		want     []string
		wantAll  bool
		extra    []string
	}{
		{name: "single profile", profiles: []string{"GITOPS"}, want: []string{"gitops"}},
		{name: "union without duplicates", profiles: []string{"DOCKER", "KUBERNETES"}, want: []string{"docker", "endpoints", "gitops", "helm", "kubernetes", "stacks"}},
		{name: "none configured means the default", want: []string{"auth", "docker", "endpoints", "gitops", "helm", "kubernetes", "motd", "settings", "stacks", "status", "system"}},
		{name: "ALL lifts the filter", profiles: []string{"BASE", "ALL"}, wantAll: true},
		{name: "extra tags", profiles: []string{"GITOPS"}, extra: []string{"webhooks", "gitops"}, want: []string{"gitops", "webhooks"}},
		{name: "unknown names add nothing", profiles: []string{"GITOPS", "NOPE"}, want: []string{"gitops"}},
	}

	for _, tt := range tests {
		tags, all := profileTags(tt.profiles, tt.extra)
		assert.Equal(t, tt.want, tags, tt.name)
		assert.Equal(t, tt.wantAll, all, tt.name)
	}

	assert.Equal(t, []string{"BASE", "DOCKER", "KUBERNETES", "GITOPS"}, DefaultProfiles)
	assert.Equal(t, []string{"ADMIN", "BASE", "DOCKER", "EDGE", "GITOPS", "KUBERNETES", "ALL"}, ProfileNames())
}

func TestValidateProfiles(t *testing.T) {
	t.Parallel()

	require.NoError(t, ValidateProfiles(nil))
	require.NoError(t, ValidateProfiles([]string{"BASE", "EDGE", "ALL"}))
	require.EqualError(t, ValidateProfiles([]string{"BASE", "base"}),
		`unknown MCP profile "base"; available: ADMIN, BASE, DOCKER, EDGE, GITOPS, KUBERNETES, ALL`)
}

func TestToolInProfiles(t *testing.T) {
	t.Parallel()

	stacks := Tool{Tags: []string{"stacks"}}
	both := Tool{Tags: []string{"edge_stacks", "users"}}
	untagged := Tool{}

	assert.True(t, stacks.inProfiles([]string{"docker", "stacks"}, false))
	assert.False(t, stacks.inProfiles([]string{"users"}, false))
	assert.True(t, stacks.inProfiles(nil, true))
	assert.True(t, both.inProfiles([]string{"users"}, false), "one allowed tag is enough")
	assert.True(t, untagged.inProfiles(nil, false), "a tool without tags is in every profile")
}
