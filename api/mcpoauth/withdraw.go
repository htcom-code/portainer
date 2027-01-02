package mcpoauth

import (
	"slices"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"
)

// ApplyWithdrawals ends the access that a change of the settings takes back,
// in the transaction that stores the change. Access that has no basis
// anymore is refused at every use in any case; it is ended here so that
// undoing the change does not bring it back.
//
//   - With another public URL every grant is deleted: each was given for the
//     endpoint at its address.
//   - The grants of clients that are not accepted anymore are deleted, those
//     of a registered client and those of a document host.
//   - Authorizations in progress are cancelled, by raising the epoch in the
//     settings. Without that a code approved before the change could be
//     exchanged after the change was undone.
//
// before is the configuration before the change, settings holds the new one.
// The caller stores the settings.
func ApplyWithdrawals(tx dataservices.DataStoreTx, before Config, settings *portainer.Settings) error {
	after := ConfigFromSettings(settings)
	moved := before.PublicURL != after.PublicURL

	if moved || withdrawsClients(before, after) {
		settings.MCPSettings.OAuth.Epoch++
	}

	if moved {
		return tx.MCPOAuthGrant().DeleteAll()
	}

	grants, err := tx.MCPOAuthGrant().ReadAll(func(grant portainer.MCPOAuthGrant) bool {
		return !after.acceptsClient(grant.ClientID)
	})
	if err != nil {
		return err
	}

	for _, grant := range grants {
		if err := tx.MCPOAuthGrant().Delete(grant.ID); err != nil {
			return err
		}
	}

	return nil
}

// withdrawsClients tells whether a registered client, one of its redirect
// URIs or a document host is missing from the new configuration.
func withdrawsClients(before, after Config) bool {
	for _, host := range before.DocumentHosts {
		if !slices.Contains(after.DocumentHosts, host) {
			return true
		}
	}

	for _, client := range before.Clients {
		i := slices.IndexFunc(after.Clients, func(other portainer.MCPOAuthClient) bool { return other.ID == client.ID })
		if i < 0 {
			return true
		}

		for _, redirectURI := range client.RedirectURIs {
			if !slices.Contains(after.Clients[i].RedirectURIs, redirectURI) {
				return true
			}
		}
	}

	return false
}
