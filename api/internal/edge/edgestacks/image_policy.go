package edgestacks

import (
	"context"
	"os"
	"path"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/docker/imagepolicy"
	"github.com/portainer/portainer/api/filesystem"
	"github.com/portainer/portainer/api/internal/endpointutils"
	"github.com/portainer/portainer/pkg/libstack"
	"github.com/portainer/portainer/pkg/libstack/compose"

	"github.com/pkg/errors"
	"github.com/rs/zerolog/log"
)

// EnforceImagePolicy checks the images of the edge stack for each of the environments. The
// images are judged by name only, because Portainer may not reach the hosts.
func EnforceImagePolicy(ctx context.Context, stack *portainer.EdgeStack, endpoints []portainer.Endpoint) error {
	if stack.DeploymentType != portainer.EdgeStackDeploymentCompose {
		return nil
	}

	var images []portainer.ImageReference

	for i := range endpoints {
		endpoint := &endpoints[i]

		policy := endpoint.SecuritySettings.ImagePolicy
		if !imagepolicy.IsOn(policy) || !endpointutils.IsDockerEndpoint(endpoint) {
			continue
		}

		if images == nil {
			var err error
			images, err = compose.Images(ctx, []string{filesystem.JoinPaths(stack.ProjectPath, stack.EntryPoint)}, libstack.Options{ProjectName: "edge_" + stack.Name})
			if err != nil && policy.Mode == portainer.ImagePolicyWarn {
				// The agent tells what is wrong with the file
				log.Warn().Err(err).Str("stack", stack.Name).Msg("unable to check the images of an edge stack")

				continue
			} else if err != nil {
				return errors.WithMessage(err, "unable to check the images of the edge stack")
			}
		}

		if err := imagepolicy.Enforce(ctx, endpoint, images, nil); err != nil {
			return errors.WithMessagef(err, "environment %s", endpoint.Name)
		}
	}

	return nil
}

// EnforceImagePolicyOnContent is EnforceImagePolicy for a new content of the Compose file. The
// content is written next to the current file for a moment, as it may refer to other files there.
func EnforceImagePolicyOnContent(ctx context.Context, stack *portainer.EdgeStack, deploymentType portainer.EdgeStackDeploymentType, content []byte, endpoints []portainer.Endpoint) error {
	if deploymentType != portainer.EdgeStackDeploymentCompose {
		return nil
	}

	updated := *stack
	updated.DeploymentType = deploymentType

	dir := path.Dir(stack.EntryPoint)

	file, err := os.CreateTemp(filesystem.JoinPaths(stack.ProjectPath, dir), ".image-policy-*.yml")
	if err != nil {
		return errors.Wrap(err, "unable to check the images of the edge stack")
	}

	defer func() {
		if err := os.Remove(file.Name()); err != nil {
			log.Warn().Err(err).Msg("unable to remove a temporary file")
		}
	}()

	_, err = file.Write(content)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}

	if err != nil {
		return errors.Wrap(err, "unable to check the images of the edge stack")
	}

	updated.EntryPoint = filesystem.JoinPaths(dir, path.Base(file.Name()))

	return EnforceImagePolicy(ctx, &updated, endpoints)
}
