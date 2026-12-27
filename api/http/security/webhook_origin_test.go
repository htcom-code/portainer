package security

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/datastore"
	"github.com/portainer/portainer/pkg/libhttp"

	"github.com/stretchr/testify/require"
)

func TestCheckWebhookOrigin(t *testing.T) {
	t.Parallel()

	trustedProxies, err := libhttp.ParseTrustedProxies([]string{"10.0.0.1"})
	require.NoError(t, err)

	_, store := datastore.MustNewTestStore(t, true, false)

	f := func(remoteAddr string, headers map[string]string, accepted bool) {
		t.Helper()

		r := httptest.NewRequest(http.MethodPost, "/webhooks/x", nil)
		r.RemoteAddr = remoteAddr
		for name, value := range headers {
			r.Header.Set(name, value)
		}

		httpErr := CheckWebhookOrigin(r, store, trustedProxies)
		if accepted {
			require.Nil(t, httpErr)

			return
		}

		require.NotNil(t, httpErr)
		require.Equal(t, http.StatusForbidden, httpErr.StatusCode)
	}

	// The default accepts calls from everywhere
	f("203.0.113.5:1", nil, true)
	f("192.168.1.1:1", map[string]string{"X-Forwarded-For": "203.0.113.5"}, true)

	require.NoError(t, store.UpdateTx(func(tx dataservices.DataStoreTx) error {
		settings, err := tx.Settings().Settings()
		if err != nil {
			return err
		}

		settings.WebhooksFromPrivateNetworksOnly = true

		return tx.Settings().UpdateSettings(settings)
	}))

	// Without a proxy
	f("192.168.1.20:1", nil, true)
	f("172.17.0.1:1", nil, true)
	f("127.0.0.1:1", nil, true)
	f("[fd00::1]:1", nil, true)
	f("[::ffff:192.168.1.20]:1", nil, true)
	f("203.0.113.5:1", nil, false)
	f("[2001:db8::1]:1", nil, false)
	f("not-an-address", nil, false)

	// Behind the declared proxy
	f("10.0.0.1:1", map[string]string{"X-Forwarded-For": "192.168.1.20"}, true)
	f("10.0.0.1:1", map[string]string{"X-Forwarded-For": "203.0.113.5"}, false)
	f("10.0.0.1:1", map[string]string{"X-Forwarded-For": "192.168.1.20, 203.0.113.5"}, false)
	f("10.0.0.1:1", nil, false)

	// Behind a proxy that is not declared, or with a made-up header
	f("10.0.0.2:1", map[string]string{"X-Forwarded-For": "203.0.113.5"}, false)
	f("10.0.0.2:1", map[string]string{"X-Real-Ip": "192.168.1.20"}, false)
	f("203.0.113.5:1", map[string]string{"X-Forwarded-For": "192.168.1.20"}, false)
	f("10.0.0.2:1", map[string]string{"Forwarded": "for=192.168.1.20"}, false)
}
