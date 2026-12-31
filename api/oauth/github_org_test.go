package oauth

import (
	"net/url"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/oauth/oauthtest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestAuthenticate_GitHubOrganizations(t *testing.T) {
	t.Parallel()

	srv := oauthtest.NewServer()
	defer srv.Close()

	f := func(name string, allowed []string, memberships map[string]string, member, expectErr bool) {
		t.Helper()

		srv.Set(func(srv *oauthtest.Server) { srv.GitHubMemberships = memberships })

		service := NewService()
		provider := srv.Provider(portainer.OAuthProviderKindGitHub)
		provider.AllowedGitHubOrganizations = allowed
		verifier := oauth2.GenerateVerifier()

		info, err := service.Authenticate(t.Context(), &provider, login(t, srv, service, &provider, verifier), verifier, testNonce)
		if expectErr {
			require.Error(t, err, name)
			return
		}

		require.NoError(t, err, name)
		assert.Equal(t, member, GitHubOrganizationAllowed(&provider, info), name)
	}

	company := []string{"my-company"}
	team := []string{"my-company/platform"}

	f("no restriction", nil, nil, true, false)
	f("member", company, map[string]string{"my-company": "active"}, true, false)
	f("invited", company, map[string]string{"my-company": "pending"}, false, false)
	f("unknown state", company, map[string]string{"my-company": ""}, false, false)
	f("not a member", company, map[string]string{"other": "active"}, false, false)
	f("the organization blocks the application", company, map[string]string{"my-company": "403"}, false, false)

	f("team member", team, map[string]string{"my-company/platform": "active"}, true, false)
	f("member of the organization only", team, map[string]string{"my-company": "active"}, false, false)
	f("member of one of them", []string{"other", "my-company"}, map[string]string{"my-company": "active"}, true, false)

	// A doubt is not a membership, but it does not undo another one
	f("GitHub fails", company, map[string]string{"my-company": "500"}, false, true)
	f("token refused", company, map[string]string{"my-company": "401"}, false, true)
	f("GitHub fails for another organization", []string{"other", "my-company"}, map[string]string{"other": "500", "my-company": "active"}, true, false)
}

func TestAuthCodeURL_GitHubOrganizationScope(t *testing.T) {
	t.Parallel()

	f := func(scopes string, organizations []string, expected string) {
		t.Helper()

		provider := &portainer.OAuthProvider{
			Kind:                       portainer.OAuthProviderKindGitHub,
			AuthorizationURI:           "https://github.com/login/oauth/authorize",
			Scopes:                     scopes,
			AllowedGitHubOrganizations: organizations,
		}

		u, err := url.Parse(NewService().AuthCodeURL(provider, testState, oauth2.GenerateVerifier(), testNonce))
		require.NoError(t, err)
		assert.Equal(t, expected, u.Query().Get("scope"))
	}

	f("read:user user:email", nil, "read:user user:email")
	f("read:user user:email", []string{"my-company"}, "read:user user:email read:org")
	f("read:user,read:org", []string{"my-company"}, "read:user read:org")
	f("read:user admin:org", []string{"my-company"}, "read:user admin:org")
}

func TestNormalizeGitHubOrganizations(t *testing.T) {
	t.Parallel()

	organizations, err := normalizeGitHubOrganizations([]string{" @My-Company ", "my-company", "", "My-Company/Platform"})
	require.NoError(t, err)
	assert.Equal(t, []string{"my-company", "my-company/platform"}, organizations)

	_, err = normalizeGitHubOrganizations(make([]string, maxGitHubOrganizations+1))
	require.NoError(t, err, "blank entries do not count")
}
