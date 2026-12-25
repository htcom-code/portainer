package oauthidentity

import (
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/database/boltdb"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/logs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestService(t *testing.T) {
	t.Parallel()

	conn := &boltdb.DbConnection{Path: t.TempDir()}
	require.NoError(t, conn.Open())
	defer logs.CloseAndLogErr(conn)

	service, err := NewService(conn)
	require.NoError(t, err)

	google := &portainer.OAuthIdentity{ProviderID: "google", Subject: "42", UserID: 2, Username: "jdoe"}
	github := &portainer.OAuthIdentity{ProviderID: "github", Subject: "42", UserID: 3, Username: "jdoe"}
	linked := &portainer.OAuthIdentity{ProviderID: "github", Subject: "43", UserID: 2, Username: "john"}

	for _, identity := range []*portainer.OAuthIdentity{google, github, linked} {
		require.NoError(t, service.Create(identity))
		assert.NotZero(t, identity.ID)
		assert.NotZero(t, identity.CreatedAt)
	}

	// The same subject at two providers is two identities
	found, err := service.IdentityByProviderSubject("google", "42")
	require.NoError(t, err)
	assert.Equal(t, portainer.UserID(2), found.UserID)

	found, err = service.IdentityByProviderSubject("github", "42")
	require.NoError(t, err)
	assert.Equal(t, portainer.UserID(3), found.UserID)

	_, err = service.IdentityByProviderSubject("google", "43")
	require.True(t, dataservices.IsErrObjectNotFound(err))

	// Subjects are opaque: no case folding
	require.NoError(t, service.Create(&portainer.OAuthIdentity{ProviderID: "sso", Subject: "Abc", UserID: 4}))
	_, err = service.IdentityByProviderSubject("sso", "abc")
	require.True(t, dataservices.IsErrObjectNotFound(err))

	identities, err := service.IdentitiesByUserID(2)
	require.NoError(t, err)
	assert.Len(t, identities, 2)

	require.NoError(t, service.DeleteByProviderID("github"))
	identities, err = service.IdentitiesByUserID(2)
	require.NoError(t, err)
	require.Len(t, identities, 1)
	assert.Equal(t, "google", identities[0].ProviderID)

	require.NoError(t, service.DeleteByUserID(2))
	all, err := service.ReadAll()
	require.NoError(t, err)
	require.Len(t, all, 1)
	assert.Equal(t, "sso", all[0].ProviderID)
}
