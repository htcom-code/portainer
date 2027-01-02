package imagepolicy

import (
	"context"
	"errors"
	"net/http"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"

	"github.com/rs/zerolog/log"
)

const (
	reasonSource     = "its source is not allowed"
	reasonID         = "an ID does not tell its source"
	reasonBuilt      = "it is built and not pulled"
	reasonLocal      = "the image on the host was not pulled from an allowed source"
	reasonUnverified = "the registry does not confirm the image on the host"
)

// Violation names the images that an image policy does not allow.
type Violation struct {
	names    []string
	problems []string
	sources  []string
}

func (v *Violation) Error() string {
	return "The image policy of this environment does not allow " + strings.Join(v.problems, ", ") +
		". Allowed image sources: " + strings.Join(v.sources, ", ")
}

// HTTPError returns the response for a violation, and nil for any other error.
func HTTPError(err error) *httperror.HandlerError {
	var violation *Violation
	if !errors.As(err, &violation) {
		return nil
	}

	return httperror.Forbidden(violation.Error(), violation)
}

// Check returns the images that the policy does not allow, or nil. With a nil host, only
// the names are checked.
func Check(ctx context.Context, policy portainer.ImagePolicy, images []portainer.ImageReference, host *Host) *Violation {
	if !IsOn(policy) {
		return nil
	}

	violation := &Violation{sources: policy.AllowedSources}

	for _, image := range images {
		reason := ""

		switch {
		case image.Built:
			reason = reasonBuilt
		case host != nil:
			reason = host.check(ctx, image.Name, policy.AllowedSources)
		default:
			reason = checkName(image.Name, policy.AllowedSources)
		}

		if reason != "" {
			violation.names = append(violation.names, image.Name)
			violation.problems = append(violation.problems, image.Name+" ("+reason+")")
		}
	}

	if len(violation.names) == 0 {
		return nil
	}

	return violation
}

func checkName(name string, sources []string) string {
	repository, ok := repositoryOf(name)
	if !ok {
		return reasonID
	}

	if !isAllowed(repository, sources) {
		return reasonSource
	}

	return ""
}

// Enforce is called right before images are started. Images that are not allowed go to the
// activity log. They are an error if the policy blocks them, and otherwise a warning.
func Enforce(ctx context.Context, endpoint *portainer.Endpoint, images []portainer.ImageReference, host *Host) error {
	violation := Check(ctx, endpoint.SecuritySettings.ImagePolicy, images, host)
	if violation == nil {
		return nil
	}

	blocked := endpoint.SecuritySettings.ImagePolicy.Mode == portainer.ImagePolicyBlock
	record(ctx, endpoint, violation, blocked)

	if blocked {
		return violation
	}

	audit.Warn(ctx, violation.Error())

	return nil
}

// Precheck checks the names before a deployment starts that calls Enforce later. So the
// request that starts it is refused, and nothing is stored for it. A warning is not recorded
// here, as Enforce does that.
func Precheck(ctx context.Context, endpoint *portainer.Endpoint, images []portainer.ImageReference) error {
	if endpoint.SecuritySettings.ImagePolicy.Mode == portainer.ImagePolicyBlock {
		return Enforce(ctx, endpoint, images, nil)
	}

	if violation := Check(ctx, endpoint.SecuritySettings.ImagePolicy, images, nil); violation != nil {
		audit.Warn(ctx, violation.Error())
	}

	return nil
}

func record(ctx context.Context, endpoint *portainer.Endpoint, violation *Violation, blocked bool) {
	log.Warn().
		Str("environment", endpoint.Name).
		Strs("images", violation.names).
		Bool("blocked", blocked).
		Msg("the image policy does not allow an image")

	action, status := "Image policy warning: ", http.StatusOK
	if blocked {
		action, status = "Image policy blocked: ", http.StatusForbidden
	}

	audit.RecordEvent(ctx, audit.ActivityLog{
		Context: endpoint.Name,
		Action:  action + strings.Join(violation.names, ", "),
		Status:  status,
	})
}
