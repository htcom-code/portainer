// Package imagepolicy decides which images may be started in an environment.
package imagepolicy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	portainer "github.com/portainer/portainer/api"

	"go.podman.io/image/v5/docker/reference"
)

const dockerHub = "docker.io"

var fullImageID = regexp.MustCompile(`^(?:sha256:.*|[a-f0-9]{64})$`)

// IsOn tells whether policy restricts anything.
func IsOn(policy portainer.ImagePolicy) bool {
	return policy.Mode == portainer.ImagePolicyWarn || policy.Mode == portainer.ImagePolicyBlock
}

// Normalize returns policy in the form that Enforce expects, or what is wrong with it.
func Normalize(policy portainer.ImagePolicy) (portainer.ImagePolicy, error) {
	normalized := portainer.ImagePolicy{Mode: policy.Mode, AllowedSources: []string{}}

	switch policy.Mode {
	case "":
		normalized.Mode = portainer.ImagePolicyOff
	case portainer.ImagePolicyOff, portainer.ImagePolicyWarn, portainer.ImagePolicyBlock:
	default:
		return normalized, fmt.Errorf("invalid image policy mode %q, it must be off, warn or block", policy.Mode)
	}

	for _, source := range policy.AllowedSources {
		if strings.TrimSpace(source) == "" {
			continue
		}

		source, err := normalizeSource(source)
		if err != nil {
			return normalized, err
		}

		if !slices.Contains(normalized.AllowedSources, source) {
			normalized.AllowedSources = append(normalized.AllowedSources, source)
		}
	}

	if IsOn(normalized) && len(normalized.AllowedSources) == 0 {
		return normalized, errors.New("an image policy needs at least one allowed image source")
	}

	return normalized, nil
}

// normalizeSource returns a registry host in lower case, followed by the path if there is one.
func normalizeSource(source string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(source), "/")
	host, path, hasPath := strings.Cut(trimmed, "/")
	host = normalizeHost(host)

	// Without a dot or a port, Docker takes the first part for a user of Docker Hub
	if host != "localhost" && !strings.ContainsAny(host, ".:") {
		return "", fmt.Errorf("invalid image source %q, it must start with a registry host, such as registry.example.com:5000/team or docker.io/library", source)
	}

	if !hasPath {
		path = "any"
	}

	named, err := reference.ParseNormalizedNamed(host + "/" + path)
	if err != nil {
		return "", fmt.Errorf("invalid image source %q: %w", source, err)
	}

	if !reference.IsNameOnly(named) {
		return "", fmt.Errorf("invalid image source %q, it must not have a tag or a digest", source)
	}

	if !hasPath {
		return host, nil
	}

	return host + "/" + path, nil
}

func normalizeHost(host string) string {
	host = strings.ToLower(host)
	if host == "index."+dockerHub {
		return dockerHub
	}

	return host
}

// repositoryOf returns the registry host and the path of an image. It returns false for
// what is not a name, such as an ID.
func repositoryOf(image string) (string, bool) {
	// The parser would take sha256 for the name of an image on Docker Hub
	if fullImageID.MatchString(image) {
		return "", false
	}

	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return "", false
	}

	host, path := normalizeHost(reference.Domain(named)), reference.Path(named)
	if host == dockerHub && !strings.Contains(path, "/") {
		path = "library/" + path
	}

	return host + "/" + path, true
}

// isAllowed compares whole parts of the path, so that host/team does not allow host/team-b.
func isAllowed(repository string, sources []string) bool {
	return slices.ContainsFunc(sources, func(source string) bool {
		return repository == source || strings.HasPrefix(repository, source+"/")
	})
}
