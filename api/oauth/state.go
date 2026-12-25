package oauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/segmentio/encoding/json"
	"golang.org/x/oauth2"
)

const (
	// StateTTL is how long a login may stay at the provider before the callback is refused
	StateTTL = 10 * time.Minute

	// maxUsedStates bounds the memory of the single-use check. An entry is only added by a callback
	// that presents a login sealed by this server, so filling it takes that many complete, rate limited
	// round trips within StateTTL; when it is full, callbacks are refused rather than replays accepted.
	maxUsedStates = 100000
)

var (
	// ErrInvalidState is returned for a state that is unknown, expired, already used or presented by another browser
	ErrInvalidState = errors.New("invalid OAuth state")
	// ErrTooManyLogins is returned when the single-use check cannot remember one more state
	ErrTooManyLogins = errors.New("too many OAuth logins in progress")
)

// LoginState is what the server needs to remember between the redirection to the provider and the callback
type LoginState struct {
	ProviderID   string    `json:"p"`
	CodeVerifier string    `json:"v"`
	Nonce        string    `json:"n"`
	State        string    `json:"s"`
	ExpiresAt    time.Time `json:"e"`
}

// StateStore issues and checks the logins in flight without keeping them.
//
// A login (state, provider, PKCE verifier, nonce, expiry) is sealed with AES-256-GCM under a key that
// lives in memory, and handed to the browser as a cookie; the state alone goes to the provider. On
// return the cookie proves that this browser started that login: it cannot be forged or altered, and its
// content, verifier and nonce included, cannot be read. Starting a login therefore costs the server no
// memory, so nothing can be exhausted by starting many (the first design kept every pending login and
// could be filled by two addresses).
//
// The only thing kept is the set of states already redeemed, for StateTTL, so that a state works once.
// The key is per process, like the session signing key: a restart cancels the logins in flight.
type StateStore struct {
	aead cipher.AEAD

	mu   sync.Mutex
	used map[[sha256.Size]byte]time.Time
	now  func() time.Time
}

// NewStateStore creates a store with a fresh sealing key
func NewStateStore() *StateStore {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}

	return &StateStore{
		aead: aead,
		used: make(map[[sha256.Size]byte]time.Time),
		now:  time.Now,
	}
}

// StateHandle returns a short, non secret name derived from a state. The cookie of a login is named after
// it, so that several logins of one browser (several tabs) do not overwrite each other.
func StateHandle(state string) string {
	sum := sha256.Sum256([]byte("handle:" + state))

	return hex.EncodeToString(sum[:8])
}

// Create starts a login for a provider. It returns the state to send to the provider, the sealed login
// to hand to the browser, and the login itself (PKCE verifier and nonce for the authorization request).
func (s *StateStore) Create(providerID string) (state string, sealed string, login LoginState, err error) {
	if state, err = randomToken(); err != nil {
		return "", "", LoginState{}, err
	}

	nonce, err := randomToken()
	if err != nil {
		return "", "", LoginState{}, err
	}

	login = LoginState{
		ProviderID:   providerID,
		CodeVerifier: oauth2.GenerateVerifier(),
		Nonce:        nonce,
		State:        state,
		ExpiresAt:    s.now().Add(StateTTL),
	}

	plaintext, err := json.Marshal(login)
	if err != nil {
		return "", "", LoginState{}, err
	}

	gcmNonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(gcmNonce); err != nil {
		return "", "", LoginState{}, err
	}

	sealed = base64.RawURLEncoding.EncodeToString(s.aead.Seal(gcmNonce, gcmNonce, plaintext, nil))

	return state, sealed, login, nil
}

// Peek opens a sealed login without redeeming it. It only tells what this server sealed and when it expires.
func (s *StateStore) Peek(sealed string) (LoginState, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < s.aead.NonceSize() {
		return LoginState{}, ErrInvalidState
	}

	plaintext, err := s.aead.Open(nil, raw[:s.aead.NonceSize()], raw[s.aead.NonceSize():], nil)
	if err != nil {
		return LoginState{}, ErrInvalidState
	}

	var login LoginState
	if err := json.Unmarshal(plaintext, &login); err != nil {
		return LoginState{}, ErrInvalidState
	}

	return login, nil
}

// Consume checks that the sealed login presented by the browser is the one of the state returned by the
// provider, that it has not expired, and that the state was not redeemed before. A state works once.
func (s *StateStore) Consume(state, sealed string) (LoginState, error) {
	if state == "" || sealed == "" {
		return LoginState{}, ErrInvalidState
	}

	login, err := s.Peek(sealed)
	if err != nil {
		return LoginState{}, err
	}

	if subtle.ConstantTimeCompare([]byte(login.State), []byte(state)) != 1 {
		return LoginState{}, ErrInvalidState
	}

	now := s.now()
	if !login.ExpiresAt.After(now) {
		return LoginState{}, ErrInvalidState
	}

	key := sha256.Sum256([]byte(state))

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, redeemed := s.used[key]; redeemed {
		return LoginState{}, ErrInvalidState
	}

	if len(s.used) >= maxUsedStates {
		for k, expiresAt := range s.used {
			if !expiresAt.After(now) {
				delete(s.used, k)
			}
		}

		if len(s.used) >= maxUsedStates {
			return LoginState{}, ErrTooManyLogins
		}
	}

	// Remembered until the login expires; after that the expiry refuses it
	s.used[key] = login.ExpiresAt

	return login, nil
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}
