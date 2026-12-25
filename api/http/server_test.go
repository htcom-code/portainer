package http

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/portainer/portainer/api/crypto"
	"github.com/portainer/portainer/pkg/fips"
	"github.com/stretchr/testify/require"
)

func init() {
	fips.InitFIPS(false)
}

// startHTTPSServer serves handler over TLS on a loopback port using the same
// constructor as the real server, and returns the listener address.
func startHTTPSServer(t *testing.T, handler http.Handler, http2Disabled bool) string {
	t.Helper()

	// Borrow the self-signed certificate that httptest generates.
	certSource := httptest.NewTLSServer(http.NotFoundHandler())
	cert := certSource.TLS.Certificates[0]
	certSource.Close()

	srv := newHTTPSServer("127.0.0.1:0", handler, nil, http2Disabled)
	srv.TLSConfig.Certificates = []tls.Certificate{cert}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	return ln.Addr().String()
}

func negotiatedProtocol(t *testing.T, addr string) string {
	t.Helper()

	tlsConfig := crypto.CreateTLSConfiguration(true)
	tlsConfig.NextProtos = []string{"h2", "http/1.1"}

	conn, err := tls.Dial("tcp", addr, tlsConfig)
	require.NoError(t, err)

	proto := conn.ConnectionState().NegotiatedProtocol
	require.NoError(t, conn.Close())

	return proto
}

func TestNewHTTPSServer_NegotiatesHTTP2ByDefault(t *testing.T) {
	t.Parallel()

	addr := startHTTPSServer(t, http.NotFoundHandler(), false)

	require.Equal(t, "h2", negotiatedProtocol(t, addr))
}

func TestNewHTTPSServer_HTTP2Disabled(t *testing.T) {
	t.Parallel()

	addr := startHTTPSServer(t, http.NotFoundHandler(), true)

	require.Equal(t, "http/1.1", negotiatedProtocol(t, addr))
}

func TestNewHTTPSServer_ServesRequestsOverHTTP2(t *testing.T) {
	t.Parallel()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Proto))
	})
	addr := startHTTPSServer(t, handler, false)

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   crypto.CreateTLSConfiguration(true),
		ForceAttemptHTTP2: true,
	}}

	resp, err := client.Get("https://" + addr + "/")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	require.Equal(t, 2, resp.ProtoMajor)
}

func TestNewHTTPSServer_Limits(t *testing.T) {
	t.Parallel()

	enabled := newHTTPSServer("127.0.0.1:0", http.NotFoundHandler(), nil, false)
	require.Equal(t, httpsIdleTimeout, enabled.IdleTimeout)
	require.Nil(t, enabled.TLSNextProto)
	require.NotNil(t, enabled.HTTP2)
	require.Equal(t, http2MaxConcurrentStreams, enabled.HTTP2.MaxConcurrentStreams)

	disabled := newHTTPSServer("127.0.0.1:0", http.NotFoundHandler(), nil, true)
	require.Equal(t, httpsIdleTimeout, disabled.IdleTimeout)
	require.NotNil(t, disabled.TLSNextProto)
	require.Empty(t, disabled.TLSNextProto)
}

// A WebSocket upgrade must keep working on a listener that also speaks HTTP/2:
// the client opens it on an HTTP/1.1 connection.
func TestNewHTTPSServer_WebSocketUpgradeWithHTTP2Enabled(t *testing.T) {
	t.Parallel()

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		msgType, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}

		_ = conn.WriteMessage(msgType, msg)
	})
	addr := startHTTPSServer(t, handler, false)

	dialer := websocket.Dialer{
		TLSClientConfig: crypto.CreateTLSConfiguration(true),
	}

	conn, resp, err := dialer.Dial("wss://"+addr+"/", nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, resp.Body.Close())

	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

	require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte("ping")))

	_, msg, err := conn.ReadMessage()
	require.NoError(t, err)
	require.Equal(t, "ping", string(msg))
}
