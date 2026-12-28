package authorization

import (
	"fmt"

	portainer "github.com/portainer/portainer/api"
)

const (
	// StandardRoleID is the role of everybody with access who is not limited by another role.
	StandardRoleID portainer.RoleID = 3

	// ReadOnlyRoleID is the role that may look, but not change anything.
	//
	// It is not 4, the ID that the UI once had for it: old migrations gave 4 to all users
	// with access, who would lose their write access.
	ReadOnlyRoleID portainer.RoleID = 101

	// firstEnforcedRoleID is the first ID that limits a user. The server never looked at
	// the IDs below it, so that they say nothing about what a user may do.
	firstEnforcedRoleID portainer.RoleID = 100
)

// EnforcedRoles returns the roles that the server distinguishes. The priorities are the
// ones that GetHighestPriorityRole describes.
func EnforcedRoles() []portainer.Role {
	return []portainer.Role{
		{
			ID:             StandardRoleID,
			Name:           "Standard user",
			Description:    "Full control of assigned resources in an environment",
			Authorizations: portainer.Authorizations{},
			Priority:       5,
		},
		{
			ID:             ReadOnlyRoleID,
			Name:           "Read-only user",
			Description:    "Read-only access of assigned resources in an environment",
			Authorizations: portainer.Authorizations{},
			Priority:       6,
		},
	}
}

// ResolveEnforcedAccess is ResolveUserEndpointAccess with the roles of EnforcedRoles. It
// returns nil only for a user without access. The roles of input are ignored.
func ResolveEnforcedAccess(input ResolverInput) *ResolvedAccess {
	endpoint := portainer.Endpoint{ID: input.Endpoint.ID}
	endpoint.UserAccessPolicies, endpoint.TeamAccessPolicies = enforcedPolicies(input, input.Endpoint.UserAccessPolicies, input.Endpoint.TeamAccessPolicies)

	group := portainer.EndpointGroup{ID: input.EndpointGroup.ID}
	group.UserAccessPolicies, group.TeamAccessPolicies = enforcedPolicies(input, input.EndpointGroup.UserAccessPolicies, input.EndpointGroup.TeamAccessPolicies)

	input.Endpoint, input.EndpointGroup, input.Roles = &endpoint, group, EnforcedRoles()

	return ResolveUserEndpointAccess(input)
}

// IsReadOnly reports whether the user may access the environment only to look.
func IsReadOnly(userID portainer.UserID, memberships []portainer.TeamMembership, endpoint *portainer.Endpoint, group *portainer.EndpointGroup) bool {
	input := ResolverInput{User: &portainer.User{ID: userID}, Endpoint: endpoint, UserMemberships: memberships}
	if group != nil {
		input.EndpointGroup = *group
	}

	access := ResolveEnforcedAccess(input)

	return access != nil && access.Role.ID == ReadOnlyRoleID
}

// ValidatePolicies refuses the IDs of roles that this version does not know.
func ValidatePolicies(users portainer.UserAccessPolicies, teams portainer.TeamAccessPolicies) error {
	for _, policy := range users {
		if err := validateRoleID(policy.RoleID); err != nil {
			return err
		}
	}

	for _, policy := range teams {
		if err := validateRoleID(policy.RoleID); err != nil {
			return err
		}
	}

	return nil
}

func validateRoleID(id portainer.RoleID) error {
	if id < 0 || id >= firstEnforcedRoleID && id != ReadOnlyRoleID {
		return fmt.Errorf("unknown role: %d", id)
	}

	return nil
}

// enforcedPolicies returns the policies that concern the user, with the ID of the role
// that is enforced for each.
func enforcedPolicies(input ResolverInput, users portainer.UserAccessPolicies, teams portainer.TeamAccessPolicies) (portainer.UserAccessPolicies, portainer.TeamAccessPolicies) {
	userPolicies, teamPolicies := portainer.UserAccessPolicies{}, portainer.TeamAccessPolicies{}

	if policy, ok := users[input.User.ID]; ok {
		userPolicies[input.User.ID] = enforcedPolicy(policy)
	}

	for _, membership := range input.UserMemberships {
		if policy, ok := teams[membership.TeamID]; ok {
			teamPolicies[membership.TeamID] = enforcedPolicy(policy)
		}
	}

	return userPolicies, teamPolicies
}

// enforcedPolicy treats a role of a later version, which is there after a downgrade, as
// the most limited one.
func enforcedPolicy(policy portainer.AccessPolicy) portainer.AccessPolicy {
	if policy.RoleID < firstEnforcedRoleID {
		return portainer.AccessPolicy{RoleID: StandardRoleID}
	}

	return portainer.AccessPolicy{RoleID: ReadOnlyRoleID}
}
