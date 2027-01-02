package exec

import (
	"os"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/filesystem"

	"github.com/stretchr/testify/require"
)

func TestStackImages(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		require.NoError(t, os.WriteFile(filesystem.JoinPaths(dir, name), []byte(content), 0o600))
	}

	write(".env", "TAG=from-file\nREGISTRY=registry.example.com\n")
	write("compose.yml", `
services:
  web:
    image: ${REGISTRY}/web:${TAG}
  db:
    image: postgres
  hidden:
    image: debug
    profiles: [debug]
`)
	write("override.yml", `
services:
  db:
    image: registry.example.com/postgres
  built:
    build: .
`)
	write("swarm.yml", `
version: "3.8"
services:
  web:
    image: registry.example.com/web:${TAG}
`)

	stack := &portainer.Stack{
		Name: "test", ProjectPath: dir, EntryPoint: "compose.yml", AdditionalFiles: []string{"override.yml"},
		Env: []portainer.Pair{{Name: "TAG", Value: "from-stack"}},
	}

	images, err := (&ComposeStackManager{}).Images(t.Context(), stack)
	require.NoError(t, err)
	require.ElementsMatch(t, []portainer.ImageReference{
		{Name: "registry.example.com/web:from-stack"},
		{Name: "registry.example.com/postgres"},
		{Name: "service built", Built: true},
	}, images)

	images, err = (&SwarmStackManager{}).Images(&portainer.Stack{Name: "test", ProjectPath: dir, EntryPoint: "swarm.yml", Env: stack.Env})
	require.NoError(t, err)
	require.Equal(t, []portainer.ImageReference{{Name: "registry.example.com/web:from-stack"}}, images)
}
