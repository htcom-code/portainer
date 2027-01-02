package imagepolicy

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/docker/images"

	"github.com/containerd/errdefs"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
	"github.com/rs/zerolog/log"
)

var shortImageID = regexp.MustCompile(`^[a-f0-9]{1,64}$`)

// Host looks at the images that are already on a Docker host. A name alone does not tell
// where such an image comes from, since everything can be built, tagged or loaded with it.
type Host struct {
	client    client.APIClient
	dataStore dataservices.DataStore
}

// NewHost returns the host that cli is connected to. The registries of dataStore are used
// to ask a registry for an image.
func NewHost(cli client.APIClient, dataStore dataservices.DataStore) *Host {
	return &Host{client: cli, dataStore: dataStore}
}

// check returns why an image must not be started, or nothing. An image that is not on the
// host is judged by its name, because it will be pulled from there.
func (h *Host) check(ctx context.Context, name string, sources []string) string {
	repository, isName := repositoryOf(name)

	inspect, err := h.client.ImageInspect(ctx, name)
	if errdefs.IsNotFound(err) {
		return checkName(name, sources)
	} else if err != nil {
		return fmt.Sprintf("the image on the host can't be inspected: %s", err)
	}

	if isName && !refersToID(name, &inspect) && !isAllowed(repository, sources) {
		return reasonSource
	}

	var digests []string
	for _, digest := range inspect.RepoDigests {
		if repository, ok := repositoryOf(digest); ok && isAllowed(repository, sources) {
			digests = append(digests, digest)
		}
	}

	if len(digests) == 0 {
		return reasonLocal
	}

	return h.verifyDigests(ctx, digests)
}

// verifyDigests asks the registry for the image if the host can't be believed. With the
// containerd image store, Docker makes up a digest for every tag, also of a built image.
// The classic store only has the digests of images that were pulled or pushed.
func (h *Host) verifyDigests(ctx context.Context, digests []string) string {
	info, err := h.client.Info(ctx)
	if err != nil {
		return fmt.Sprintf("the image store of the host is unknown: %s", err)
	}

	if !slices.ContainsFunc(info.DriverStatus, func(status [2]string) bool {
		return strings.HasPrefix(status[1], "io.containerd.")
	}) {
		return ""
	}

	for _, digest := range digests {
		if _, err = h.client.DistributionInspect(ctx, digest, h.registryAuth(digest)); err == nil {
			return ""
		}
	}

	log.Debug().Err(err).Strs("digests", digests).Msg("an image was not found in its registry")

	return reasonUnverified
}

func (h *Host) registryAuth(name string) string {
	img, err := images.ParseImage(images.ParseImageOptions{Name: name})
	if err != nil || h.dataStore == nil {
		return ""
	}

	auth, err := images.NewRegistryClient(h.dataStore).EncodedRegistryAuth(img)
	if err != nil {
		log.Debug().Err(err).Str("image", name).Msg("no credentials for the registry, asking it without")

		return ""
	}

	return auth
}

// refersToID tells whether Docker found an image by its ID and not by its name.
func refersToID(name string, inspect *image.InspectResponse) bool {
	if !shortImageID.MatchString(name) || !strings.HasPrefix(strings.TrimPrefix(inspect.ID, "sha256:"), name) {
		return false
	}

	repository, _ := repositoryOf(name)

	return !slices.ContainsFunc(inspect.RepoTags, func(tag string) bool {
		tagged, ok := repositoryOf(tag)

		return ok && tagged == repository
	})
}
