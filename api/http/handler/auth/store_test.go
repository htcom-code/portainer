package auth

import (
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/dataservices"

	"github.com/stretchr/testify/require"
)

// Helpers that read and write the test store through transactions

func getSettings(t *testing.T, dataStore dataservices.DataStore) *portainer.Settings {
	t.Helper()

	var settings *portainer.Settings
	require.NoError(t, dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		settings, err = tx.Settings().Settings()

		return err
	}))

	return settings
}

func changeSettings(t *testing.T, dataStore dataservices.DataStore, change func(settings *portainer.Settings)) {
	t.Helper()

	require.NoError(t, dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		settings, err := tx.Settings().Settings()
		if err != nil {
			return err
		}

		change(settings)

		return tx.Settings().UpdateSettings(settings)
	}))
}

func createUser(t *testing.T, dataStore dataservices.DataStore, user *portainer.User) {
	t.Helper()

	require.NoError(t, dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return tx.User().Create(user)
	}))
}

func changeUser(t *testing.T, dataStore dataservices.DataStore, id portainer.UserID, change func(user *portainer.User)) {
	t.Helper()

	require.NoError(t, dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		user, err := tx.User().Read(id)
		if err != nil {
			return err
		}

		change(user)

		return tx.User().Update(id, user)
	}))
}

func deleteUser(t *testing.T, dataStore dataservices.DataStore, id portainer.UserID) {
	t.Helper()

	require.NoError(t, dataStore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		return tx.User().Delete(id)
	}))
}

func getUser(t *testing.T, dataStore dataservices.DataStore, id portainer.UserID) *portainer.User {
	t.Helper()

	var user *portainer.User
	require.NoError(t, dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		user, err = tx.User().Read(id)

		return err
	}))

	return user
}

func getUserByUsername(t *testing.T, dataStore dataservices.DataStore, username string) *portainer.User {
	t.Helper()

	var user *portainer.User
	require.NoError(t, dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		user, err = tx.User().UserByUsername(username)

		return err
	}))

	return user
}

func getUsers(t *testing.T, dataStore dataservices.DataStore) []portainer.User {
	t.Helper()

	var users []portainer.User
	require.NoError(t, dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		users, err = tx.User().ReadAll()

		return err
	}))

	return users
}
