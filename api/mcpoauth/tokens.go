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

// parseToken returns the grant a token names.
func parseToken(prefix, token string) (portainer.MCPOAuthGrantID, bool) {
	rest, ok := strings.CutPrefix(token, prefix)
	if !ok {
		return 0, false
	}

	number, secret, ok := strings.Cut(rest, "_")
	if !ok || len(secret) < 43 || len(token) > 128 {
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
