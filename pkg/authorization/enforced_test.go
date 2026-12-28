package authorization

import (
	"testing"

	portainer "github.com/portainer/portainer/api"

	"github.com/stretchr/testify/require"
)

func TestIsReadOnly(t *testing.T) {
	t.Parallel()

	const user, teamA, teamB = portainer.UserID(2), portainer.TeamID(1), portainer.TeamID(2)

	users := func(role portainer.RoleID) portainer.UserAccessPolicies {
		return portainer.UserAccessPolicies{user: {RoleID: role}}
	}
	teams := func(a, b portainer.RoleID) portainer.TeamAccessPolicies {
		return portainer.TeamAccessPolicies{teamA: {RoleID: a}, teamB: {RoleID: b}}
	}

	tests := []struct {
		name     string
		endpoint portainer.Endpoint
		group    portainer.EndpointGroup
		want     bool
	}{
		{name: "no access"},
		{name: "access saved without a role", endpoint: portainer.Endpoint{UserAccessPolicies: users(0)}},
		{name: "standard", endpoint: portainer.Endpoint{UserAccessPolicies: users(StandardRoleID)}},
		{name: "ID 4 of an old migration", endpoint: portainer.Endpoint{UserAccessPolicies: users(4)}},
		{name: "read-only", endpoint: portainer.Endpoint{UserAccessPolicies: users(ReadOnlyRoleID)}, want: true},
		{name: "unknown role of a later version", endpoint: portainer.Endpoint{UserAccessPolicies: users(150)}, want: true},
		{name: "read-only on the group", group: portainer.EndpointGroup{UserAccessPolicies: users(ReadOnlyRoleID)}, want: true},
		{name: "environment before group", endpoint: portainer.Endpoint{UserAccessPolicies: users(0)}, group: portainer.EndpointGroup{UserAccessPolicies: users(ReadOnlyRoleID)}},
		{name: "user on group before team on environment", endpoint: portainer.Endpoint{TeamAccessPolicies: teams(0, 0)}, group: portainer.EndpointGroup{UserAccessPolicies: users(ReadOnlyRoleID)}, want: true},
		{name: "read-only wins among teams", endpoint: portainer.Endpoint{TeamAccessPolicies: teams(0, ReadOnlyRoleID)}, want: true},
		{name: "team on environment before team on group", endpoint: portainer.Endpoint{TeamAccessPolicies: teams(0, 0)}, group: portainer.EndpointGroup{TeamAccessPolicies: teams(ReadOnlyRoleID, 0)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			memberships := []portainer.TeamMembership{{UserID: user, TeamID: teamA}, {UserID: user, TeamID: teamB}}
			require.Equal(t, tt.want, IsReadOnly(user, memberships, &tt.endpoint, &tt.group))
			require.False(t, IsReadOnly(99, nil, &tt.endpoint, &tt.group))
		})
	}
}

func TestValidatePolicies(t *testing.T) {
	t.Parallel()

	for id, valid := range map[portainer.RoleID]bool{0: true, 3: true, 99: true, 100: false, ReadOnlyRoleID: true, 102: false, -1: false} {
		require.Equal(t, valid, ValidatePolicies(portainer.UserAccessPolicies{1: {RoleID: id}}, nil) == nil, "user role %d", id)
		require.Equal(t, valid, ValidatePolicies(nil, portainer.TeamAccessPolicies{1: {RoleID: id}}) == nil, "team role %d", id)
	}
}
