package oauth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	portainer "github.com/portainer/portainer/api"

	"github.com/pkg/errors"
	"github.com/rs/zerolog/log"
	"github.com/segmentio/encoding/json"
	"golang.org/x/oauth2"
)

const (
	// gitHubOrgScope lets a token read the memberships of its user
	gitHubOrgScope = "read:org"

	maxGitHubOrganizations = 20
)

// An organization name, or an organization and the slug of one of its teams
var gitHubOrganizationRegexp = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(/[a-z0-9_][a-z0-9_-]*)?$`)

func normalizeGitHubOrganizations(entries []string) ([]string, error) {
	result := make([]string, 0, len(entries))

	for _, entry := range entries {
		// GitHub compares both names regardless of the letter case
		entry = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(entry), "@"))
		if entry == "" || slices.Contains(result, entry) {
			continue
		}

		if !gitHubOrganizationRegexp.MatchString(entry) {
			return nil, fmt.Errorf("invalid GitHub organization %q. Value must be an organization or organization/team", entry)
		}

		result = append(result, entry)
	}

	if len(result) > maxGitHubOrganizations {
		return nil, fmt.Errorf("at most %d GitHub organizations or teams are supported", maxGitHubOrganizations)
	}

	return result, nil
}

// GitHubOrganizationAllowed tells whether the identity passes the allowed organizations of a provider
func GitHubOrganizationAllowed(provider *portainer.OAuthProvider, info *portainer.OAuthUserInfo) bool {
	return len(provider.AllowedGitHubOrganizations) == 0 || info.GitHubOrganizationMember
}

// isGitHubOrganizationMember asks GitHub, with the token of the user, whether the user is an active
// member of one of the allowed organizations or teams. GitHub does not tell "not a member" from "the
// organization does not let this application see it": both are a refusal. When GitHub cannot be asked
// about an entry and no other entry passes, the error is returned: nobody is let in on a doubt.
func isGitHubOrganizationMember(ctx context.Context, accessToken, userURI, login string, allowed []string) (bool, error) {
	base, err := url.Parse(userURI)
	if err != nil {
		return false, err
	}

	// https://api.github.com/user, or https://<host>/api/v3/user on a GitHub Enterprise Server
	base = &url.URL{Scheme: base.Scheme, Host: base.Host, Path: strings.TrimSuffix(strings.TrimSuffix(base.Path, "/"), "/user")}

	var failure error

	for _, entry := range allowed {
		org, team, isTeam := strings.Cut(entry, "/")

		uri := base.JoinPath("user", "memberships", "orgs", url.PathEscape(org))
		if isTeam {
			uri = base.JoinPath("orgs", url.PathEscape(org), "teams", url.PathEscape(team), "memberships", url.PathEscape(login))
		}

		body, _, err := fetch(ctx, accessToken, uri.String())

		var refusal *oauth2.RetrieveError
		if errors.As(err, &refusal) && refusal.Response != nil &&
			(refusal.Response.StatusCode == http.StatusNotFound || refusal.Response.StatusCode == http.StatusForbidden) {
			log.Debug().
				Str("organization", entry).
				Int("status", refusal.Response.StatusCode).
				Msg("GitHub does not confirm the membership (403: the organization may have to approve the OAuth app)")

			continue
		} else if err != nil {
			failure = errors.Wrapf(err, "failed retrieving the membership of the GitHub organization %q", entry)

			continue
		}

		var membership struct {
			State string `json:"state"`
		}

		if err := json.Unmarshal(body, &membership); err != nil {
			failure = errors.Wrapf(err, "failed reading the membership of the GitHub organization %q", entry)

			continue
		}

		// "pending" is an invitation that was not accepted
		if membership.State == "active" {
			return true, nil
		}
	}

	return false, failure
}

// withGitHubOrgScope adds the scope that the membership check needs, unless the scopes include it
func withGitHubOrgScope(scopes []string) []string {
	for _, scope := range []string{gitHubOrgScope, "write:org", "admin:org"} {
		if slices.Contains(scopes, scope) {
			return scopes
		}
	}

	return append(scopes, gitHubOrgScope)
}
