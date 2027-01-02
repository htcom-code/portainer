package mcpoauth_test

import (
	"net/http"
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (s *server) put(payload map[string]any) {
	s.t.Helper()

	r := s.sendJSON(http.MethodPut, s.url+"/api/settings", payload, bearer(s.adminJWT))
	require.Equal(s.t, http.StatusOK, r.status, string(r.body))
	assert.NotContains(s.t, string(r.body), "Epoch", "kept by the server, not part of the API")
}

func oauthSettings(fields map[string]any) map[string]any {
	return map[string]any{"MCPSettings": map[string]any{"OAuth": fields}}
}

func clientNamed(id string, redirectURIs ...string) map[string]any {
	return map[string]any{"ID": id, "Name": "Test Client", "RedirectURIs": redirectURIs}
}

// What an administrator takes back stays taken back: when the change is
// undone, the grants made before it, the codes approved before it and the
// requests opened before it are not valid again.
func TestUndoneWithdrawalBringsNothingBack(t *testing.T) {
	t.Parallel()

	const extraRedirect = "https://extra.example/callback"

	client := clientNamed(clientID, redirectURI, extraRedirect)

	for name, tt := range map[string]struct {
		change, undo func(s *server) map[string]any
		grantEnds    bool
	}{
		"public URL": {
			change:    func(*server) map[string]any { return map[string]any{"PublicURL": "https://other.example.com"} },
			undo:      func(s *server) map[string]any { return map[string]any{"PublicURL": s.public} },
			grantEnds: true,
		},
		"client": {
			change:    func(*server) map[string]any { return oauthSettings(map[string]any{"Clients": []any{}}) },
			undo:      func(*server) map[string]any { return oauthSettings(map[string]any{"Clients": []any{client}}) },
			grantEnds: true,
		},
		// The application stays connected: it was authorized at an address
		// that is still registered. Authorizations in progress start again.
		"redirect URI": {
			change: func(*server) map[string]any {
				return oauthSettings(map[string]any{"Clients": []any{clientNamed(clientID, redirectURI)}})
			},
			undo: func(*server) map[string]any { return oauthSettings(map[string]any{"Clients": []any{client}}) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s := newServer(t, "")
			s.put(oauthSettings(map[string]any{"Clients": []any{client}}))

			issued := s.signIn(s.aliceJWT, false)
			code := s.code(s.aliceJWT, false)
			sealed := s.authorize(s.authorizeParams())

			s.put(tt.change(s))
			s.put(tt.undo(s))

			assert.Equal(t, !tt.grantEnds, s.accepted(issued.AccessToken))

			r := s.exchange(code)
			assert.Equal(t, http.StatusBadRequest, r.status)
			assert.Equal(t, "invalid_grant", r.field(t, "error"))

			decision := map[string]any{"Request": sealed, "Approve": true}
			assert.Equal(t, http.StatusBadRequest, s.sendJSON(http.MethodPost, s.issuer()+"/consent", decision, bearer(s.aliceJWT)).status)

			// Started again, everything works.
			assert.True(t, s.accepted(s.signIn(s.aliceJWT, false).AccessToken))
		})
	}
}

// Changes that take nothing back disturb nobody.
func TestSettingsThatWithdrawNothingKeepAuthorizations(t *testing.T) {
	t.Parallel()

	s := newServer(t, "")
	s.put(oauthSettings(map[string]any{"Clients": []any{clientNamed(clientID, redirectURI)}}))

	issued := s.signIn(s.aliceJWT, false)
	code := s.code(s.aliceJWT, false)

	s.put(map[string]any{"PublicURL": s.public, "LogoURL": "https://example.com/logo.png"})
	s.put(oauthSettings(map[string]any{
		"Clients":             []any{clientNamed(clientID, redirectURI, "https://added.example/callback"), clientNamed("another", redirectURI)},
		"ClientDocumentHosts": []string{"claude.ai", "vscode.dev", "added.example"},
	}))

	assert.True(t, s.accepted(issued.AccessToken))
	assert.Equal(t, http.StatusOK, s.exchange(code).status)
}

// Removing a host ends the grants of the clients described there and no others.
func TestRemovedDocumentHostEndsItsGrants(t *testing.T) {
	t.Parallel()

	s := newServer(t, "")
	registered := s.signIn(s.aliceJWT, false)

	grantOf := func(client string) portainer.MCPOAuthGrantID {
		grant := &portainer.MCPOAuthGrant{UserID: 2, ClientID: client, Resource: s.resource()}
		require.NoError(t, s.store.UpdateTx(func(tx dataservices.DataStoreTx) error { return tx.MCPOAuthGrant().Create(grant) }))

		return grant.ID
	}

	// The default hosts were in effect without having been saved.
	kept := grantOf("https://claude.ai/client.json")
	removed := grantOf("https://vscode.dev/client.json")

	s.put(oauthSettings(map[string]any{"ClientDocumentHosts": []string{"claude.ai"}}))
	s.put(oauthSettings(map[string]any{"ClientDocumentHosts": []string{"claude.ai", "vscode.dev"}}))

	require.NoError(t, s.store.ViewTx(func(tx dataservices.DataStoreTx) error {
		_, err := tx.MCPOAuthGrant().Read(kept)
		require.NoError(t, err)

		_, err = tx.MCPOAuthGrant().Read(removed)
		assert.True(t, tx.IsErrObjectNotFound(err))

		return nil
	}))
	assert.True(t, s.accepted(registered.AccessToken))
}
