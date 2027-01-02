package settings

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/portainer/portainer/pkg/libhttp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSettingsInspect_undeclaredProxy(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		forwardedFor string
		trusted      string
		want         bool
	}{
		"direct":                     {"", "", false},
		"behind an undeclared proxy": {"203.0.113.7", "", true},
		"behind another proxy":       {"203.0.113.7", "10.0.0.1", true},
		"behind a declared proxy":    {"203.0.113.7", "192.0.2.0/24", false},
	} {
		handler, _ := newSettingsTestHandler(t)

		var err error
		handler.TrustedProxies, err = libhttp.ParseTrustedProxies([]string{tt.trusted})
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodGet, "/settings", nil) // from 192.0.2.1
		if tt.forwardedFor != "" {
			r.Header.Set("X-Forwarded-For", tt.forwardedFor)
		}

		w := httptest.NewRecorder()
		require.Nil(t, handler.settingsInspect(w, r))

		var answer map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer))
		assert.Equal(t, tt.want, answer["UndeclaredProxy"], name)
		assert.Contains(t, answer, "MCPSettings", "next to the settings, not around them")
	}
}
