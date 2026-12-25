package publicurl

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/portainer/portainer/pkg/libhttp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestForRequest(t *testing.T) {
	t.Parallel()

	const publicURL = "https://gateway.example.com/portainer"

	trusted, err := libhttp.ParseTrustedProxies([]string{"10.0.0.0/24"})
	require.NoError(t, err)

	request := func(host, remoteAddr, forwardedHost string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/settings/public", nil)
		r.Host = host
		r.RemoteAddr = remoteAddr
		if forwardedHost != "" {
			r.Header.Set("X-Forwarded-Host", forwardedHost)
		}

		return r
	}

	// Through the gateway, which forwards the host
	assert.Equal(t, publicURL, ForRequest(publicURL, request("gateway.example.com", "10.0.0.1:4000", ""), nil))
	assert.Equal(t, publicURL, ForRequest(publicURL, request("gateway.example.com", "10.0.0.1:4000", ""), trusted))

	// At Portainer's own address
	assert.Empty(t, ForRequest(publicURL, request("10.0.0.5:9443", "203.0.113.9:4000", ""), trusted))
	assert.Empty(t, ForRequest(publicURL, request("gateway.example.com:9443", "203.0.113.9:4000", ""), trusted))

	// No public URL
	assert.Empty(t, ForRequest("", request("gateway.example.com", "10.0.0.1:4000", ""), trusted))

	// A gateway that sends another Host: only when it is a trusted proxy
	assert.Empty(t, ForRequest(publicURL, request("portainer.internal:9000", "10.0.0.1:4000", "gateway.example.com"), nil))
	assert.Equal(t, publicURL, ForRequest(publicURL, request("portainer.internal:9000", "10.0.0.1:4000", "gateway.example.com"), trusted))
	assert.Equal(t, publicURL, ForRequest(publicURL, request("portainer.internal:9000", "10.0.0.1:4000", "evil.example.org, gateway.example.com"), trusted), "the last entry is the proxy's")
	assert.Empty(t, ForRequest(publicURL, request("portainer.internal:9000", "10.0.0.1:4000", "gateway.example.com, evil.example.org"), trusted))

	// Nobody else's X-Forwarded-Host, and a trusted proxy that forwards none falls back to Host
	assert.Empty(t, ForRequest(publicURL, request("10.0.0.5:9443", "203.0.113.9:4000", "gateway.example.com"), trusted))
	assert.Equal(t, "gateway.example.com", RequestedHost(request("gateway.example.com", "10.0.0.1:4000", ""), trusted))
	assert.Equal(t, "10.0.0.5:9443", RequestedHost(request("10.0.0.5:9443", "203.0.113.9:4000", "gateway.example.com"), trusted))
}
