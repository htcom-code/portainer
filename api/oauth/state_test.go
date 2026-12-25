package oauth

import (
	"encoding/base64"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStateStore(t *testing.T) {
	t.Parallel()

	store := NewStateStore()

	state, sealed, created, err := store.Create("google")
	require.NoError(t, err)
	assert.NotEmpty(t, created.CodeVerifier)
	assert.NotEmpty(t, created.Nonce)

	otherState, otherSealed, otherCreated, err := store.Create("github")
	require.NoError(t, err)
	assert.NotEqual(t, state, otherState)
	assert.NotEqual(t, created.CodeVerifier, otherCreated.CodeVerifier)
	assert.NotEqual(t, created.Nonce, otherCreated.Nonce)
	assert.NotEqual(t, StateHandle(state), StateHandle(otherState))

	// What the browser holds reveals neither the state, nor the verifier, nor the nonce
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	require.NoError(t, err)
	for _, secret := range []string{state, created.CodeVerifier, created.Nonce, "google"} {
		assert.NotContains(t, string(raw), secret)
	}
	assert.NotContains(t, StateHandle(state), state[:8])

	// A state presented with the login of another one (another browser, or another tab) is refused...
	_, err = store.Consume(state, otherSealed)
	require.ErrorIs(t, err, ErrInvalidState)

	// ...without spending either: a stranger who learns a state cannot burn the login of its owner
	login, err := store.Consume(state, sealed)
	require.NoError(t, err)
	assert.Equal(t, "google", login.ProviderID)
	assert.Equal(t, created.CodeVerifier, login.CodeVerifier)
	assert.Equal(t, created.Nonce, login.Nonce)

	// It works once
	_, err = store.Consume(state, sealed)
	require.ErrorIs(t, err, ErrInvalidState)

	login, err = store.Consume(otherState, otherSealed)
	require.NoError(t, err)
	assert.Equal(t, "github", login.ProviderID)

	// Unknown, empty, altered and foreign values are refused
	state, sealed, _, err = store.Create("google")
	require.NoError(t, err)

	altered := []byte(sealed)
	altered[len(altered)-1] ^= 1

	_, sealedElsewhere, _, err := NewStateStore().Create("google")
	require.NoError(t, err)

	for _, presented := range []string{"", "not-base64!", "c2hvcnQ", string(altered), sealedElsewhere} {
		_, err = store.Consume(state, presented)
		require.ErrorIs(t, err, ErrInvalidState, presented)
	}

	_, err = store.Consume("", sealed)
	require.ErrorIs(t, err, ErrInvalidState)
	_, err = store.Consume("unknown", sealed)
	require.ErrorIs(t, err, ErrInvalidState)

	_, err = store.Consume(state, sealed)
	require.NoError(t, err)
}

func TestStateStore_Expiry(t *testing.T) {
	t.Parallel()

	now := time.Now()
	store := NewStateStore()
	store.now = func() time.Time { return now }

	state, sealed, _, err := store.Create("google")
	require.NoError(t, err)

	now = now.Add(StateTTL + time.Second)

	_, err = store.Consume(state, sealed)
	require.ErrorIs(t, err, ErrInvalidState)
}

// Starting logins must not cost the server anything it could run out of: the first design kept every
// pending login in a map capped at 10 000, which two addresses could keep full.
func TestStateStore_StartingLoginsKeepsNothing(t *testing.T) { //nolint:paralleltest // measures the heap
	store := NewStateStore()

	// A legitimate login, started before the flood
	state, sealed, _, err := store.Create("google")
	require.NoError(t, err)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	for range 50000 {
		_, _, _, err := store.Create("google")
		require.NoError(t, err)
	}

	runtime.GC()
	runtime.ReadMemStats(&after)

	assert.Empty(t, store.used, "nothing is remembered for a login that was only started")
	assert.Less(t, int64(after.HeapAlloc)-int64(before.HeapAlloc), int64(4<<20), "50 000 started logins retain no memory")

	// ...and it still completes after it
	_, err = store.Consume(state, sealed)
	require.NoError(t, err)
}

func TestStateStore_RedeemedStatesAreBounded(t *testing.T) {
	t.Parallel()

	now := time.Now()
	store := NewStateStore()
	store.now = func() time.Time { return now }

	state, sealed, _, err := store.Create("google")
	require.NoError(t, err)

	// The single-use memory is full of states redeemed just now
	for i := range maxUsedStates {
		var key [32]byte
		key[0], key[1], key[2], key[3] = byte(i), byte(i>>8), byte(i>>16), 1
		store.used[key] = now.Add(StateTTL)
	}

	// Refused rather than accepted without being able to remember it
	_, err = store.Consume(state, sealed)
	require.ErrorIs(t, err, ErrTooManyLogins)

	// Expired entries make room
	now = now.Add(StateTTL - time.Second)
	state, sealed, _, err = store.Create("google")
	require.NoError(t, err)
	now = now.Add(2 * time.Second)

	_, err = store.Consume(state, sealed)
	require.NoError(t, err)
	assert.Len(t, store.used, 1)
}
