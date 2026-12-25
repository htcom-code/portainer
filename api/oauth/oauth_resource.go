package oauth

import (
	"errors"
	"strconv"
	"strings"
	"unicode"
)

// maxUsernameLength bounds the name taken from a provider, which becomes a Portainer username
const maxUsernameLength = 255

// GetUsername reads the user identifier from the claims of a provider. The value becomes a username, so
// surrounding spaces are removed and a name that is too long or holds control characters is refused.
func GetUsername(datamap map[string]any, userIdentifier string) (string, error) {
	username, ok := datamap[userIdentifier].(string)
	if !ok {
		if number, isNumber := datamap[userIdentifier].(float64); isNumber && number != 0 {
			username = strconv.Itoa(int(number))
		}
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return "", errors.New("failed to extract username from oauth resource")
	}

	if len(username) > maxUsernameLength || strings.ContainsFunc(username, unicode.IsControl) {
		return "", errors.New("the username returned by the oauth resource is not acceptable")
	}

	return username, nil
}
