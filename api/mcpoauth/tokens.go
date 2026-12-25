package mcpoauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"

	portainer "github.com/portainer/portainer/api"
)

const (
	// AccessTokenPrefix starts every access token. The bouncer uses it to
	// tell an MCP token from a session token before looking at anything else.
	AccessTokenPrefix = "pmo_"
	// RefreshTokenPrefix starts every refresh token.
	RefreshTokenPrefix = "pmr_"

	secretBytes = 32
	secretChars = 43 // secretBytes in unpadded base64
	familyBytes = 16
	familyChars = 22
)

func randomString() string {
	b := make([]byte, secretBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}

	return base64.RawURLEncoding.EncodeToString(b)
}

// newToken returns a token for a grant and the digest to store. The token
// names its grant so that it is found without a search; the name gives
// nothing away, the 256 random bits behind it are the secret.
func newToken(prefix string, id portainer.MCPOAuthGrantID) (token, digest string) {
	token = prefix + strconv.Itoa(int(id)) + "_" + randomString()

	return token, Digest(token)
}

// randomFamily returns the part that all refresh tokens of one grant share.
func randomFamily() string {
	b := make([]byte, familyBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}

	return base64.RawURLEncoding.EncodeToString(b)
}

// newRefreshToken returns a refresh token of a grant and the digest to
// store. After the name of the grant it carries the family part of the grant
// and then its own secret:
//
//	pmr_<grant>_<family, 22 characters><secret, 43 characters>
//
// The family part is random, the same in every refresh token of the grant,
// and stored as a digest. It is what tells an earlier token of the grant,
// which someone must have been given, from a string that merely names the
// grant, which anyone can write: only the former ends the grant when it is
// presented again, and it does so whatever its age.
func newRefreshToken(id portainer.MCPOAuthGrantID, family string) (token, digest string) {
	token = RefreshTokenPrefix + strconv.Itoa(int(id)) + "_" + family + randomString()

	return token, Digest(token)
}

// refreshFamily returns the family part of a refresh token.
func refreshFamily(token string) (string, bool) {
	if _, ok := parseToken(RefreshTokenPrefix, token); !ok {
		return "", false
	}

	_, rest, _ := strings.Cut(strings.TrimPrefix(token, RefreshTokenPrefix), "_")

	return rest[:familyChars], true
}

// parseToken returns the grant a token names.
func parseToken(prefix, token string) (portainer.MCPOAuthGrantID, bool) {
	rest, ok := strings.CutPrefix(token, prefix)
	if !ok {
		return 0, false
	}

	length := secretChars
	if prefix == RefreshTokenPrefix {
		length += familyChars
	}

	number, secret, ok := strings.Cut(rest, "_")
	if !ok || len(secret) != length {
		return 0, false
	}

	id, err := strconv.Atoi(number)
	if err != nil || id <= 0 {
		return 0, false
	}

	return portainer.MCPOAuthGrantID(id), true
}

// Digest is what is stored of a token or a code.
func Digest(secret string) string {
	sum := sha256.Sum256([]byte(secret))

	return hex.EncodeToString(sum[:])
}

func sameDigest(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// IsToken tells whether a credential claims to be a token of this server, access or refresh.
func IsToken(token string) bool {
	return strings.HasPrefix(token, AccessTokenPrefix) || strings.HasPrefix(token, RefreshTokenPrefix)
}
