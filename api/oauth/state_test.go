package oauth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStateStore(t *testing.T) {
	t.Parallel()

	store := NewStateStore()

	browser, err := NewBinding()
	require.NoError(t, err)
	otherBrowser, err := NewBinding()
	require.NoError(t, err)

	state, created, err := store.Create("google", browser)
	require.NoError(t, err)
	assert.NotEmpty(t, created.CodeVerifier)
	assert.NotEmpty(t, created.Nonce)

	otherState, otherCreated, err := store.Create("github", browser)
	require.NoError(t, err)
	assert.NotEqual(t, state, otherState)
	assert.NotEqual(t, created.CodeVerifier, otherCreated.CodeVerifier)
	assert.NotEqual(t, created.Nonce, otherCreated.Nonce)

	// The state carries the provider and the secrets of its own login
	login, err := store.Consume(state, browser)
	require.NoError(t, err)
	assert.Equal(t, "google", login.ProviderID)
	assert.Equal(t, created.CodeVerifier, login.CodeVerifier)
	assert.Equal(t, created.Nonce, login.Nonce)

	// It works once
	_, err = store.Consume(state, browser)
	require.ErrorIs(t, err, ErrInvalidState)

	// A state presented by another browser is refused, and burnt
	_, err = store.Consume(otherState, otherBrowser)
	require.ErrorIs(t, err, ErrInvalidState)
	_, err = store.Consume(otherState, browser)
	require.ErrorIs(t, err, ErrInvalidState)

	// Unknown and empty values are refused
	_, err = store.Consume("unknown", browser)
	require.ErrorIs(t, err, ErrInvalidState)
	_, err = store.Consume("", browser)
	require.ErrorIs(t, err, ErrInvalidState)

	state, _, err = store.Create("google", browser)
	require.NoError(t, err)
	_, err = store.Consume(state, "")
	require.ErrorIs(t, err, ErrInvalidState)
	_, err = store.Consume(state, browser)
	require.ErrorIs(t, err, ErrInvalidState, "a state presented without binding is burnt too")

	_, _, err = store.Create("google", "")
	require.ErrorIs(t, err, ErrInvalidState)
}

func TestStateStore_Expiry(t *testing.T) {
	t.Parallel()

	now := time.Now()
	store := NewStateStore()
	store.now = func() time.Time { return now }

	state, _, err := store.Create("google", "browser")
	require.NoError(t, err)

	now = now.Add(StateTTL + time.Second)

	_, err = store.Consume(state, "browser")
	require.ErrorIs(t, err, ErrInvalidState)
}

func TestStateStore_Bounded(t *testing.T) {
	t.Parallel()

	now := time.Now()
	store := NewStateStore()
	store.now = func() time.Time { return now }

	for range maxPendingStates {
		_, _, err := store.Create("google", "browser")
		require.NoError(t, err)
	}

	_, _, err := store.Create("google", "browser")
	require.ErrorIs(t, err, ErrTooManyPendingLogins)

	// Expired logins make room
	now = now.Add(StateTTL + time.Second)

	_, _, err = store.Create("google", "browser")
	require.NoError(t, err)
	assert.Len(t, store.pending, 1)
}
