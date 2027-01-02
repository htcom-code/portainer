package deployments

import (
	"context"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/docker/imagepolicy"
	"github.com/portainer/portainer/api/logs"

	"github.com/pkg/errors"
	"github.com/rs/zerolog/log"
)

// PrecheckImages refuses a stack with an image that the policy of endpoint blocks. The
// functions that deploy a stack check it again, and then also the images on the host.
func (d *stackDeployer) PrecheckImages(ctx context.Context, stack *portainer.Stack, endpoint *portainer.Endpoint) error {
	images, err := d.restrictedImages(ctx, stack, endpoint)
	if err != nil || images == nil {
		return err
	}

	return imagepolicy.Precheck(ctx, endpoint, images)
}

// enforceImagePolicy is called right before a stack is deployed.
func (d *stackDeployer) enforceImagePolicy(ctx context.Context, stack *portainer.Stack, endpoint *portainer.Endpoint) error {
	images, err := d.restrictedImages(ctx, stack, endpoint)
	if err != nil || images == nil {
		return err
	}

	// By name only: the nodes of the swarm have their own images
	if stack.Type == portainer.DockerSwarmStack {
		return imagepolicy.Enforce(ctx, endpoint, images, nil)
	}

	cli, err := d.ClientFactory.CreateClient(endpoint, "", nil)
	if err != nil {
		return errors.Wrap(err, "unable to create Docker client")
	}
	defer logs.CloseAndLogErr(cli)

	return imagepolicy.Enforce(ctx, endpoint, images, imagepolicy.NewHost(cli, d.dataStore))
}

// restrictedImages returns the images of stack, or nil if the policy of endpoint is off.
func (d *stackDeployer) restrictedImages(ctx context.Context, stack *portainer.Stack, endpoint *portainer.Endpoint) ([]portainer.ImageReference, error) {
	policy := endpoint.SecuritySettings.ImagePolicy
	if !imagepolicy.IsOn(policy) {
		return nil, nil
	}

	var (
		images []portainer.ImageReference
		err    error
	)

	switch stack.Type {
	case portainer.DockerComposeStack:
		images, err = d.composeStackManager.Images(ctx, stack)
	case portainer.DockerSwarmStack:
		images, err = d.swarmStackManager.Images(stack)
	}

	if err != nil && policy.Mode == portainer.ImagePolicyWarn {
		// The deployment tells what is wrong with the file
		log.Warn().Err(err).Str("stack", stack.Name).Msg("unable to check the images of a stack")

		return nil, nil
	}

	return images, errors.WithMessage(err, "unable to check the images of the stack")
}
