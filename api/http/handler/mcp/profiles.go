package mcp

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ProfileAll selects every operation, whatever its tag.
const ProfileAll = "ALL"

// tagProfiles groups the tags of the API specification into the bundles an
// administrator enables. The names and the grouping come from portainer-mcp;
// the tags are those of this edition's specification.
var tagProfiles = map[string][]string{
	"BASE": {"auth", "system", "status", "settings", "motd"},
	// A registered GitOps source is needed to deploy a stack from Git, so
	// gitops travels with stacks.
	"DOCKER":     {"docker", "endpoints", "stacks", "gitops"},
	"KUBERNETES": {"kubernetes", "helm", "endpoints", "stacks", "gitops"},
	"GITOPS":     {"gitops"},
	"EDGE":       {"edge", "edge_stacks", "edge_jobs", "edge_groups"},
	"ADMIN": {
		"users", "teams", "team_memberships", "roles", "ldap", "backup", "registries",
		"endpoint_groups", "resource_controls", "tags",
	},
}

// DefaultProfiles are the profiles in effect when none is configured.
var DefaultProfiles = []string{"BASE", "DOCKER", "KUBERNETES", "GITOPS"}

// ProfileNames lists the valid profile names, ProfileAll included.
func ProfileNames() []string {
	names := make([]string, 0, len(tagProfiles)+1)
	for name := range tagProfiles {
		names = append(names, name)
	}

	sort.Strings(names)

	return append(names, ProfileAll)
}

// ValidateProfiles reports the first name that is not a profile.
func ValidateProfiles(profiles []string) error {
	for _, name := range profiles {
		if _, ok := tagProfiles[name]; !ok && name != ProfileAll {
			return fmt.Errorf("unknown MCP profile %q; available: %s", name, strings.Join(ProfileNames(), ", "))
		}
	}

	return nil
}

// profileTags resolves profiles and extra tags to the set of tags they allow. The second
// result is true when every tag is allowed. Unknown names are ignored here:
// they are refused when the settings are saved.
func profileTags(profiles, extraTags []string) (tags []string, all bool) {
	if len(profiles) == 0 {
		profiles = DefaultProfiles
	}

	for _, name := range profiles {
		if name == ProfileAll {
			return nil, true
		}

		tags = append(tags, tagProfiles[name]...)
	}

	tags = append(tags, extraTags...)

	sort.Strings(tags)

	return slices.Compact(tags), false
}
