package imagepolicy

import (
	"strings"

	portainer "github.com/portainer/portainer/api"

	"github.com/docker/docker/api/types/swarm"
)

// Named returns the reference to an image, and none for an empty name, which Docker refuses itself.
func Named(image string) []portainer.ImageReference {
	if strings.TrimSpace(image) == "" {
		return nil
	}

	return []portainer.ImageReference{{Name: image}}
}

// OfService returns the image or the plugin that a service runs.
func OfService(spec *swarm.ServiceSpec) []portainer.ImageReference {
	if plugin := spec.TaskTemplate.PluginSpec; plugin != nil {
		return Named(plugin.Remote)
	}

	if container := spec.TaskTemplate.ContainerSpec; container != nil {
		return Named(container.Image)
	}

	return nil
}
