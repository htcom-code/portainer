package mcpoauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/portainer/portainer/api/crypto"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// documentHost serves client documents over TLS on a loopback address. The
// fetcher under test trusts its certificate and, unlike the real one, is
// allowed to reach loopback and a port of its own; everything else is the
// real code.
type documentHost struct {
	*httptest.Server
	fetcher *DocumentFetcher
	hits    atomic.Int32
	// host is the name the documents are served under.
	host string
}

func newDocumentHost(t *testing.T, handler http.HandlerFunc) *documentHost {
	t.Helper()

	h := &documentHost{host: "clients.example"}
	h.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(h.Close)

	pool := x509.NewCertPool()
	pool.AddCert(h.Certificate())

	address := h.Listener.Addr().String()

	h.fetcher = newDocumentFetcher(&http.Transport{
		// Every name resolves to the test server.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		TLSClientConfig: testTLSConfig(pool),
	})
	h.fetcher.checkURL = func(u *url.URL) error {
		port := u.Port()
		u2 := *u
		u2.Host = u.Hostname()

		if port != "" && port != "8443" {
			return fmt.Errorf("unexpected port %s", port)
		}

		return checkDocumentURL(&u2)
	}

	return h
}

func testTLSConfig(pool *x509.CertPool) *tls.Config { //nolint:forbidigo
	config := crypto.CreateTLSConfiguration(false)
	config.RootCAs = pool
	config.ServerName = "example.com" // the name in the certificate of httptest

	return config
}

func (h *documentHost) id(path string) string {
	return "https://" + h.host + path
}

func documentJSON(clientID string) string {
	return `{"client_id":"` + clientID + `","client_name":"Test Client","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","application_type":"native"}`
}

func TestDocumentFetch(t *testing.T) {
	t.Parallel()

	var host *documentHost

	host = newDocumentHost(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/client.json":
			w.Header().Set("Cache-Control", "max-age=3600")
			_, _ = w.Write([]byte(documentJSON(host.id("/client.json"))))
		case "/impostor.json":
			_, _ = w.Write([]byte(documentJSON("https://claude.ai/oauth/claude-code-client-metadata")))
		case "/almost.json":
			_, _ = w.Write([]byte(documentJSON(host.id("/almost.json") + "/")))
		case "/redirect.json":
			http.Redirect(w, r, "/client.json", http.StatusFound)
		case "/huge.json":
			_, _ = w.Write([]byte(`{"client_id":"` + host.id("/huge.json") + `","client_name":"` + strings.Repeat("a", documentMaxBytes) + `"}`))
		case "/html.json":
			_, _ = w.Write([]byte("<html>not json</html>"))
		case "/confidential.json":
			_, _ = w.Write([]byte(`{"client_id":"` + host.id("/confidential.json") + `","client_name":"C","redirect_uris":["https://c.example/cb"],"token_endpoint_auth_method":"client_secret_basic"}`))
		case "/noname.json":
			_, _ = w.Write([]byte(`{"client_id":"` + host.id("/noname.json") + `","redirect_uris":["https://c.example/cb"]}`))
		case "/noredirect.json":
			_, _ = w.Write([]byte(`{"client_id":"` + host.id("/noredirect.json") + `","client_name":"C","redirect_uris":[]}`))
		case "/badredirect.json":
			_, _ = w.Write([]byte(`{"client_id":"` + host.id("/badredirect.json") + `","client_name":"C","redirect_uris":["http://internal.example/cb"]}`))
		case "/implicit.json":
			_, _ = w.Write([]byte(`{"client_id":"` + host.id("/implicit.json") + `","client_name":"C","redirect_uris":["https://c.example/cb"],"response_types":["token"]}`))
		case "/slow.json":
			select {
			case <-r.Context().Done():
			case <-time.After(documentTimeout + 2*time.Second):
			}
		default:
			http.NotFound(w, r)
		}
	})

	allowed := []string{host.host}
	ctx := t.Context()

	client, err := host.fetcher.Fetch(ctx, host.id("/client.json"), allowed)
	require.NoError(t, err)
	assert.Equal(t, host.id("/client.json"), client.ID)
	assert.Equal(t, "Test Client", client.Name)
	assert.Equal(t, ClientDocument, client.Kind)
	assert.True(t, client.AllowsRedirect("http://localhost:5555/callback"))

	// cached: no second request
	hits := host.hits.Load()
	_, err = host.fetcher.Fetch(ctx, host.id("/client.json"), allowed)
	require.NoError(t, err)
	assert.Equal(t, hits, host.hits.Load())

	// a host that was taken off the list stops working although it is cached
	_, err = host.fetcher.Fetch(ctx, host.id("/client.json"), []string{"claude.ai"})
	require.ErrorIs(t, err, ErrDocumentHostNotAllowed)
	_, err = host.fetcher.Fetch(ctx, host.id("/client.json"), nil)
	require.ErrorIs(t, err, ErrDocumentHostNotAllowed)

	for _, path := range []string{
		"/impostor.json", "/almost.json", "/redirect.json", "/huge.json", "/html.json", "/confidential.json",
		"/noname.json", "/noredirect.json", "/badredirect.json", "/implicit.json", "/missing.json",
	} {
		_, err := host.fetcher.Fetch(ctx, host.id(path), allowed)
		require.ErrorIs(t, err, ErrDocumentUnavailable, path)
	}

	// a failure is remembered for a moment: asking again does not fetch again
	hits = host.hits.Load()
	_, err = host.fetcher.Fetch(ctx, host.id("/missing.json"), allowed)
	require.ErrorIs(t, err, ErrDocumentUnavailable)
	assert.Equal(t, hits, host.hits.Load())

	// the redirect was not followed
	_, err = host.fetcher.Fetch(ctx, host.id("/redirect.json"), allowed)
	require.ErrorContains(t, err, "302")
}

func TestDocumentFetch_slowHost(t *testing.T) {
	t.Parallel()

	host := newDocumentHost(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(documentTimeout + 3*time.Second):
		}
	})

	started := time.Now()
	_, err := host.fetcher.Fetch(t.Context(), host.id("/slow.json"), []string{host.host})
	require.ErrorIs(t, err, ErrDocumentUnavailable)
	assert.Less(t, time.Since(started), documentTimeout+2*time.Second)
}

func TestDocumentFetch_cacheExpiryAndLimit(t *testing.T) {
	t.Parallel()

	var host *documentHost

	host = newDocumentHost(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(documentJSON(host.id(r.URL.Path))))
	})

	now := time.Unix(1_800_000_000, 0)
	host.fetcher.now = func() time.Time { return now }
	allowed := []string{host.host}

	_, err := host.fetcher.Fetch(t.Context(), host.id("/a"), allowed)
	require.NoError(t, err)

	now = now.Add(documentMinTTL - time.Second)
	_, err = host.fetcher.Fetch(t.Context(), host.id("/a"), allowed)
	require.NoError(t, err)
	assert.EqualValues(t, 1, host.hits.Load(), "without a cache header a document is kept for the minimum time")

	now = now.Add(2 * time.Second)
	_, err = host.fetcher.Fetch(t.Context(), host.id("/a"), allowed)
	require.NoError(t, err)
	assert.EqualValues(t, 2, host.hits.Load(), "and fetched again after it")

	// Many different addresses on an allowed host: the fetches are bounded.
	now = now.Add(2 * time.Minute)

	refused := 0

	for i := range documentFetchesPerMinute + 10 {
		if _, err := host.fetcher.Fetch(t.Context(), host.id(fmt.Sprintf("/many/%d", i)), allowed); err != nil {
			require.ErrorIs(t, err, ErrTooManyDocumentFetches)

			refused++
		}
	}

	assert.Equal(t, 10, refused)
	assert.EqualValues(t, 2+documentFetchesPerMinute, host.hits.Load())

	now = now.Add(time.Minute)
	_, err = host.fetcher.Fetch(t.Context(), host.id("/later"), allowed)
	require.NoError(t, err, "the limit is per minute")
}

// Anyone can send authorization requests, so anyone can use up the fetches
// of a minute or make a host fail. Neither may stop the sign-in of a client
// whose document was fetched before.
func TestDocumentFetch_keepsAKnownDocument(t *testing.T) {
	t.Parallel()

	var (
		host    *documentHost
		failing atomic.Bool
	)

	host = newDocumentHost(t, func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() || strings.HasPrefix(r.URL.Path, "/missing/") {
			http.Error(w, "down", http.StatusServiceUnavailable)

			return
		}

		_, _ = w.Write([]byte(documentJSON(host.id(r.URL.Path))))
	})

	now := time.Unix(1_800_000_000, 0)
	host.fetcher.now = func() time.Time { return now }
	allowed := []string{host.host}
	known := host.id("/client.json")

	_, err := host.fetcher.Fetch(t.Context(), known, allowed)
	require.NoError(t, err)

	// The document has expired and the fetches of the minute are used up by
	// someone asking for paths that do not exist.
	now = now.Add(documentMinTTL + time.Minute)

	for i := range documentFetchesPerMinute {
		_, err := host.fetcher.Fetch(t.Context(), host.id(fmt.Sprintf("/missing/%d", i)), allowed)
		require.ErrorIs(t, err, ErrDocumentUnavailable)
	}

	_, err = host.fetcher.Fetch(t.Context(), host.id("/never-seen.json"), allowed)
	require.ErrorIs(t, err, ErrTooManyDocumentFetches, "a document that was never fetched has to wait")

	client, err := host.fetcher.Fetch(t.Context(), known, allowed)
	require.NoError(t, err, "a document that was valid before is still used")
	assert.Equal(t, known, client.ID)

	// The host fails: the known document is used, and asked again later.
	now = now.Add(2 * time.Minute)
	failing.Store(true)

	hits := host.hits.Load()
	_, err = host.fetcher.Fetch(t.Context(), known, allowed)
	require.NoError(t, err)
	assert.Equal(t, hits+1, host.hits.Load(), "a new fetch was tried")

	_, err = host.fetcher.Fetch(t.Context(), known, allowed)
	require.NoError(t, err)
	assert.Equal(t, hits+1, host.hits.Load(), "and not tried again right away")

	// Many failures do not push the known document out.
	for minute := range 20 {
		now = now.Add(time.Minute + time.Second)

		for i := range documentFetchesPerMinute {
			_, _ = host.fetcher.Fetch(t.Context(), host.id(fmt.Sprintf("/missing/%d/%d", minute, i)), allowed)
		}
	}

	_, err = host.fetcher.Fetch(t.Context(), known, allowed)
	require.NoError(t, err, "600 failed paths later")

	// Not for ever: a document that could not be confirmed for a day is dropped.
	now = now.Add(documentStaleFor + time.Hour)

	_, err = host.fetcher.Fetch(t.Context(), known, allowed)
	require.ErrorIs(t, err, ErrDocumentUnavailable)

	// And never for a host that was taken off the list.
	failing.Store(false)
	now = now.Add(2 * time.Minute)

	_, err = host.fetcher.Fetch(t.Context(), known, allowed)
	require.NoError(t, err)

	_, err = host.fetcher.Fetch(t.Context(), known, []string{"claude.ai"})
	require.ErrorIs(t, err, ErrDocumentHostNotAllowed)
}

func TestDocumentURLRules(t *testing.T) {
	t.Parallel()

	fetcher := NewDocumentFetcher()
	allowed := []string{"claude.ai", "internal.example"}

	for _, id := range []string{
		"http://claude.ai/oauth/client",                 // not https
		"https://claude.ai",                             // no path
		"https://claude.ai/",                            // no path
		"https://claude.ai:8443/oauth/client",           // port
		"https://user:pw@claude.ai/oauth/client",        // credentials
		"https://claude.ai/oauth/client#fragment",       // fragment
		"https://claude.ai/oauth/../client",             // dot segment
		"https://claude.ai/oauth/./client",              // dot segment
		"https://claude.ai/" + strings.Repeat("a", 600), // too long
		"ftp://claude.ai/oauth/client",
		"claude.ai/oauth/client",
		"",
	} {
		_, err := fetcher.Fetch(t.Context(), id, allowed)
		require.ErrorIs(t, err, ErrUnknownClient, id)
	}

	// Hosts that are not on the list are not contacted at all.
	for _, id := range []string{
		"https://evil.example/client.json",
		"https://claude.ai.evil.example/client.json",
		"https://169.254.169.254/latest/meta-data",
		"https://127.0.0.1/client.json",
		"https://[::1]/client.json",
		"https://localhost/client.json",
	} {
		_, err := fetcher.Fetch(t.Context(), id, allowed)
		require.ErrorIs(t, err, ErrDocumentHostNotAllowed, id)
	}
}

func TestIsPublicAddress(t *testing.T) {
	t.Parallel()

	for _, address := range []string{
		"127.0.0.1", "127.8.8.8", "::1", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "fe80::1", "fc00::1", "fd12:3456::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1",
		"100.64.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "240.0.0.1", "255.255.255.255",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "2001:db8::1", "2002:7f00:1::1",
	} {
		assert.False(t, isPublicAddress(net.ParseIP(address)), address)
	}

	for _, address := range []string{"1.1.1.1", "8.8.8.8", "160.79.104.10", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		assert.True(t, isPublicAddress(net.ParseIP(address)), address)
	}
}

// The real dialer refuses an internal address whatever name led to it: the
// check is made on the address that is dialled.
func TestPublicDialer(t *testing.T) {
	t.Parallel()

	listener := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(listener.Close)

	_, port, err := net.SplitHostPort(listener.Listener.Addr().String())
	require.NoError(t, err)

	dialer := &publicDialer{dial: (&net.Dialer{Timeout: time.Second}).DialContext}

	for _, host := range []string{"127.0.0.1", "localhost", "[::1]", "0.0.0.0"} {
		conn, err := dialer.DialContext(t.Context(), "tcp", host+":"+port)
		if conn != nil {
			_ = conn.Close()
		}

		require.ErrorIs(t, err, errAddressNotAllowed, host)
	}
}

func TestDocumentTTL(t *testing.T) {
	t.Parallel()

	header := func(value string) http.Header { return http.Header{"Cache-Control": []string{value}} }

	assert.Equal(t, documentMinTTL, documentTTL(http.Header{}))
	assert.Equal(t, time.Hour, documentTTL(header("public, max-age=3600")))
	assert.Equal(t, documentMinTTL, documentTTL(header("max-age=1")))
	assert.Equal(t, documentMaxTTL, documentTTL(header("max-age=99999999")))
	assert.Equal(t, documentMinTTL, documentTTL(header("no-store, max-age=3600")))
	assert.Equal(t, documentMinTTL, documentTTL(header("max-age=abc")))
}
