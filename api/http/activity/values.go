package activity

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"regexp"

	"github.com/segmentio/encoding/json"
)

const (
	maxBodySize = 64 << 10
	maxElements = 20

	masked = "***"
)

var (
	// readableText matches the only fields whose text is recorded. All other text is
	// masked, so that a field nobody thought of cannot reveal a secret.
	readableText = regexp.MustCompile(`(?i)^(name|username|image|tag|kind|namespace|type|role|driver)$`)

	// secretField matches the fields that are masked with everything in them, also
	// numbers and names.
	secretField = regexp.MustCompile(`(?i)password|passwd|secret|token|credential|private|key$|cert|^auth$|^authorization$|^pin$|^(string|binary)?data$|^envs?$|^env_?vars?$|^environment(variables)?$`)
)

// readBody returns the JSON body of r, and leaves it in place for the handler. It
// returns nil for other bodies and for those that are large or of unknown size.
func readBody(r *http.Request) []byte {
	if r.Body == nil || r.ContentLength <= 0 || r.ContentLength > maxBodySize || r.Header.Get("Content-Encoding") != "" {
		return nil
	}

	// The front end and the Docker client do not always send the type
	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		mediaType, _, err := mime.ParseMediaType(contentType)
		if err != nil || !jsonType.MatchString(mediaType) {
			return nil
		}
	}

	original := r.Body
	body, err := io.ReadAll(io.LimitReader(original, r.ContentLength))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), original), original}

	if err != nil {
		return nil
	}

	return body
}

var jsonType = regexp.MustCompile(`^application/(.+\+)?json$`)

// describe returns body with the text masked that can be a secret, or an empty string
// if it is not JSON.
func describe(body []byte) string {
	if len(body) == 0 {
		return ""
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()

	var value any
	if err := decoder.Decode(&value); err != nil {
		return ""
	}

	var described bytes.Buffer
	encoder := json.NewEncoder(&described)
	encoder.SetEscapeHTML(false)

	if err := encoder.Encode(mask("", value)); err != nil {
		return ""
	}

	return string(bytes.TrimSpace(described.Bytes()))
}

func mask(field string, value any) any {
	if secretField.MatchString(field) {
		return masked
	}

	switch value := value.(type) {
	case map[string]any:
		for name := range value {
			value[name] = mask(name, value[name])
		}

		return value
	case []any:
		if len(value) > maxElements {
			value = append(value[:maxElements:maxElements], "...")
		}

		for i := range min(len(value), maxElements) {
			value[i] = mask(field, value[i])
		}

		return value
	case string:
		if value == "" || readableText.MatchString(field) {
			return value
		}

		return masked
	default:
		return value
	}
}
