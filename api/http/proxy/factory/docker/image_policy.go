package docker

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/docker/imagepolicy"
	"github.com/portainer/portainer/api/http/proxy/factory/utils"
	"github.com/portainer/portainer/api/logs"

	"github.com/docker/docker/api/types/swarm"
	"github.com/docker/docker/client"
	"github.com/segmentio/encoding/json"
)

// Not anchored at the start: an agent and Podman also take these paths below a prefix,
// such as /v2 or /libpod.
var (
	containerCreatePath = regexp.MustCompile(`/containers/create$`)
	serviceCreatePath   = regexp.MustCompile(`/services/create$`)
	serviceUpdatePath   = regexp.MustCompile(`/services/([^/]+)/update$`)
	podCreatePath       = regexp.MustCompile(`/libpod/pods/create$`)
	kubePlayPath        = regexp.MustCompile(`/libpod/(?:play/kube|kube/play)$`)
)

// enforceImagePolicy checks the image that request starts. It applies to administrators
// as well, and it returns a response if the request must not go on.
func (transport *Transport) enforceImagePolicy(request *http.Request) (*http.Response, error) {
	requestPath := path.Clean("/" + request.URL.Path)

	isContainer := containerCreatePath.MatchString(requestPath)
	isPod := podCreatePath.MatchString(requestPath)
	isKube := kubePlayPath.MatchString(requestPath)
	serviceUpdate := serviceUpdatePath.FindStringSubmatch(requestPath)
	isService := serviceUpdate != nil || serviceCreatePath.MatchString(requestPath)

	if request.Method != http.MethodPost || !isContainer && !isPod && !isKube && !isService {
		return nil, nil
	}

	securitySettings, err := transport.fetchEndpointSecuritySettings()
	if err != nil {
		return nil, err
	}

	if !imagepolicy.IsOn(securitySettings.ImagePolicy) {
		return nil, nil
	}

	endpoint := *transport.endpoint
	endpoint.SecuritySettings = *securitySettings

	// A file with any number of images in the format of Kubernetes
	if isKube {
		return imagePolicyResponse(imagepolicy.Enforce(request.Context(), &endpoint, []portainer.ImageReference{{Name: "podman kube play", Built: true}}, nil))
	}

	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}

	logs.CloseAndLogErr(request.Body)
	request.Body = io.NopCloser(bytes.NewReader(body))

	cli, err := transport.dockerClientFactory.CreateClient(transport.endpoint, request.Header.Get(portainer.PortainerAgentTargetHeader), nil)
	if err != nil {
		return nil, err
	}
	defer logs.CloseAndLogErr(cli)

	if isService {
		images, err := serviceImages(request, body, serviceUpdate, cli)
		if err != nil {
			return nil, err
		}

		// By name only: the nodes of the swarm have their own images
		return imagePolicyResponse(imagepolicy.Enforce(request.Context(), &endpoint, images, nil))
	}

	image, err := containerImage(body, isPod)
	if err != nil {
		return nil, err
	}

	return imagePolicyResponse(imagepolicy.Enforce(request.Context(), &endpoint, image, imagepolicy.NewHost(cli, transport.dataStore)))
}

func imagePolicyResponse(err error) (*http.Response, error) {
	if violation, ok := errors.AsType[*imagepolicy.Violation](err); ok {
		return utils.WriteForbiddenResponse(violation.Error())
	}

	return nil, err
}

func containerImage(body []byte, isPod bool) ([]portainer.ImageReference, error) {
	var container struct {
		Image      string `json:"Image"`
		InfraImage string `json:"infra_image"`
	}
	if err := json.Unmarshal(body, &container); err != nil {
		return nil, err
	}

	image := container.Image
	if isPod {
		image = container.InfraImage
	}

	return imagepolicy.Named(image), nil
}

// serviceImages returns what a service starts anew. A service keeps its image when it is
// only scaled, for example, and that stays possible like the start of a container.
func serviceImages(request *http.Request, body []byte, update []string, cli client.APIClient) ([]portainer.ImageReference, error) {
	var spec swarm.ServiceSpec
	if err := json.Unmarshal(body, &spec); err != nil {
		return nil, err
	}

	images := imagepolicy.OfService(&spec)
	if update == nil {
		return images, nil
	}

	service, _, err := cli.ServiceInspectWithRaw(request.Context(), update[1], swarm.ServiceInspectOptions{})
	if err != nil {
		return nil, err
	}

	if request.URL.Query().Get("rollback") == "previous" {
		if service.PreviousSpec == nil {
			return nil, nil
		}

		return imagepolicy.OfService(service.PreviousSpec), nil
	}

	if slices.Equal(images, imagepolicy.OfService(&service.Spec)) && spec.TaskTemplate.ForceUpdate == service.Spec.TaskTemplate.ForceUpdate {
		return nil, nil
	}

	return images, nil
}
