package mcpoauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"

	"github.com/segmentio/encoding/json"
)

const (
	// A decision is remembered until its request expires. Entries are only
	// added by signed-in users who open a request sealed by this server.
	maxOpenRequests = 10000
	// Codes are only issued to signed-in users who approve a request.
	maxCodes = 10000
	// A code is remembered for this long after it expired, so that a late
	// second use is still recognised as one.
	codeMemory = 10 * time.Minute
)

var (
	// ErrInvalidRequest is returned for a request that this server did not
	// seal, that has expired, was decided already or belongs to another user.
	ErrInvalidRequest = errors.New("the authorization request is not valid anymore; start again from the application")
	// ErrBusy is returned when no more requests or codes can be remembered.
	ErrBusy = errors.New("too many authorizations in progress, try again in a moment")
)

// PendingRequest is an authorization request that was validated and waits
// for the user's decision.
type PendingRequest struct {
	ID            string    `json:"i"`
	ClientID      string    `json:"c"`
	ClientName    string    `json:"n"`
	ClientKind    string    `json:"k"`
	LoopbackOnly  bool      `json:"l,omitempty"`
	RedirectURI   string    `json:"r"`
	State         string    `json:"s,omitempty"`
	CodeChallenge string    `json:"p"`
	Write         bool      `json:"w,omitempty"`
	Resource      string    `json:"a"`
	Epoch         int       `json:"g,omitempty"`
	ExpiresAt     time.Time `json:"e"`
}

// requestStore keeps the authorization requests in flight without keeping
// them: a request is sealed with AES-256-GCM under a key that lives in memory
// and travels in the address of the consent page.
//
// Anyone can send an authorization request, signed in or not. Sealing means
// that doing so costs this server no memory and no write to the database, so
// nothing can be filled up by sending many. The server only starts to
// remember a request when a signed-in user opens it: from then on it belongs
// to that user, and one decision ends it. The key is per process, like the
// session signing key: a restart cancels the requests in flight.
type requestStore struct {
	aead cipher.AEAD
	now  func() time.Time

	mu     sync.Mutex
	opened map[string]*openedRequest
}

type openedRequest struct {
	userID    portainer.UserID
	decided   bool
	expiresAt time.Time
}

func newRequestStore(now func() time.Time) *requestStore {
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

	return &requestStore{aead: aead, now: now, opened: map[string]*openedRequest{}}
}

func (s *requestStore) seal(request PendingRequest) (string, error) {
	plaintext, err := json.Marshal(request)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, plaintext, nil)), nil
}

func (s *requestStore) unseal(sealed string) (PendingRequest, error) {
	var request PendingRequest

	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < s.aead.NonceSize() {
		return request, ErrInvalidRequest
	}

	plaintext, err := s.aead.Open(nil, raw[:s.aead.NonceSize()], raw[s.aead.NonceSize():], nil)
	if err != nil {
		return request, ErrInvalidRequest
	}

	if err := json.Unmarshal(plaintext, &request); err != nil || request.ID == "" {
		return request, ErrInvalidRequest
	}

	if !request.ExpiresAt.After(s.now()) {
		return request, ErrInvalidRequest
	}

	return request, nil
}

// open returns the request for a user: the first user who opens a request
// owns it, and nobody opens a request that was decided.
func (s *requestStore) open(sealed string, userID portainer.UserID) (PendingRequest, error) {
	request, err := s.unseal(sealed)
	if err != nil {
		return request, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if entry, ok := s.opened[request.ID]; ok {
		if entry.userID != userID || entry.decided {
			return request, ErrInvalidRequest
		}

		return request, nil
	}

	if len(s.opened) >= maxOpenRequests {
		now := s.now()

		for id, entry := range s.opened {
			if !entry.expiresAt.After(now) {
				delete(s.opened, id)
			}
		}

		if len(s.opened) >= maxOpenRequests {
			return request, ErrBusy
		}
	}

	s.opened[request.ID] = &openedRequest{userID: userID, expiresAt: request.ExpiresAt}

	return request, nil
}

// decide ends the request for the user who owns it. It works once.
func (s *requestStore) decide(sealed string, userID portainer.UserID) (PendingRequest, error) {
	request, err := s.open(sealed, userID)
	if err != nil {
		return request, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entry := s.opened[request.ID]
	if entry == nil || entry.userID != userID || entry.decided {
		return request, ErrInvalidRequest
	}

	entry.decided = true

	return request, nil
}

// issuedCode is an authorization code waiting to be exchanged, or the trace
// of one that was.
type issuedCode struct {
	request PendingRequest
	userID  portainer.UserID
	write   bool
	// approvedAt is when the user approved the request.
	approvedAt time.Time
	expiresAt  time.Time
	// used is set when the code is claimed by an exchange; grantID is the
	// grant that exchange produced, once it is stored. reused is set by a
	// later use of the code that found no grant yet: the exchange that is
	// still running sees it and ends its own grant.
	used    bool
	reused  bool
	grantID portainer.MCPOAuthGrantID
}

// codeStore remembers authorization codes by their digest. They live for a
// minute and are bounded by what signed-in users approve, so they are kept in
// memory: a restart cancels the exchanges in flight.
type codeStore struct {
	now func() time.Time

	mu    sync.Mutex
	codes map[string]*issuedCode
}

func newCodeStore(now func() time.Time) *codeStore {
	return &codeStore{now: now, codes: map[string]*issuedCode{}}
}

func (s *codeStore) issue(request PendingRequest, userID portainer.UserID, write bool) (string, error) {
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.codes) >= maxCodes {
		for digest, code := range s.codes {
			if code.expiresAt.Add(codeMemory).Before(now) {
				delete(s.codes, digest)
			}
		}

		if len(s.codes) >= maxCodes {
			return "", ErrBusy
		}
	}

	code := randomString()
	s.codes[Digest(code)] = &issuedCode{request: request, userID: userID, write: write, approvedAt: now, expiresAt: now.Add(CodeTTL)}

	return code, nil
}

func (s *codeStore) sweep() {
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	for digest, code := range s.codes {
		if code.expiresAt.Add(codeMemory).Before(now) {
			delete(s.codes, digest)
		}
	}
}

func (s *requestStore) sweep() {
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	for id, entry := range s.opened {
		if !entry.expiresAt.After(now) {
			delete(s.opened, id)
		}
	}
}
