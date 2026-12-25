package csrf

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTrustedOrigins_CheckOrigin(t *testing.T) {
	t.Parallel()

	trusted := NewTrustedOrigins([]string{"https://trusted.example", "http://Dev.Example:8080"})

	tests := []struct {
		name    string
		host    string
		origin  string
		tls     bool
		wantErr error
	}{
		{name: "no Origin is a non-browser client", host: "portainer.example"},
		{name: "same origin", host: "portainer.example", origin: "https://portainer.example", tls: true},
		{name: "same origin with port", host: "portainer.example:9443", origin: "https://portainer.example:9443", tls: true},
		{name: "same origin, default port and case ignored", host: "Portainer.Example", origin: "https://portainer.example:443", tls: true},
		{name: "same origin behind a TLS-terminating proxy", host: "portainer.example", origin: "https://portainer.example"},
		{name: "same origin over plain http", host: "localhost:9000", origin: "http://localhost:9000"},
		{name: "trusted origin", host: "portainer.example", origin: "https://trusted.example", tls: true},
		{name: "trusted origin, case ignored", host: "portainer.example", origin: "http://dev.example:8080"},
		{name: "other host", host: "portainer.example", origin: "https://evil.example", tls: true, wantErr: errForeignRequestOrigin},
		{name: "same host, other port", host: "portainer.example:9443", origin: "https://portainer.example:8443", tls: true, wantErr: errForeignRequestOrigin},
		{name: "http page to the https listener of the same host", host: "portainer.example", origin: "http://portainer.example", tls: true, wantErr: errForeignRequestOrigin},
		{name: "trusted host with another scheme", host: "portainer.example", origin: "http://trusted.example", wantErr: errForeignRequestOrigin},
		{name: "opaque origin", host: "portainer.example", origin: "null", wantErr: errInvalidRequestOrigin},
		{name: "unparsable origin", host: "portainer.example", origin: "://", wantErr: errInvalidRequestOrigin},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// The check must not depend on the method: GET is covered too.
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				r := httptest.NewRequest(method, "/api/mcp", nil)
				r.Host = tt.host

				if tt.origin != "" {
					r.Header.Set("Origin", tt.origin)
				}

				if tt.tls {
					r.TLS = &tls.ConnectionState{}
				}

				err := trusted.CheckOrigin(r)
				if tt.wantErr == nil {
					require.NoError(t, err, method)
				} else {
					require.ErrorIs(t, err, tt.wantErr, method)
				}
			}
		})
	}
}
