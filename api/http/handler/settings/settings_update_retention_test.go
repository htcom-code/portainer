package settings

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSettingsUpdatePayload_AuditLogRetentionDays(t *testing.T) {
	t.Parallel()

	r := httptest.NewRequest(http.MethodPut, "/settings", nil)

	f := func(days int, valid bool) {
		t.Helper()

		err := (&settingsUpdatePayload{AuditLogRetentionDays: &days}).Validate(r)
		require.Equal(t, valid, err == nil)
	}

	f(1, true)
	f(3650, true)
	f(0, false)
	f(-1, false)
	f(3651, false)
}
