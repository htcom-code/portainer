package inprocess

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	portainer "github.com/portainer/portainer/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func boundDispatcher(handler http.HandlerFunc, opts ...Option) *Dispatcher {
	d := NewDispatcher(opts...)
	d.Bind(handler)

	return d
}

func TestDispatcher_Do_buildsServerSideRequest(t *testing.T) {
	t.Parallel()

	var got *http.Request
	var gotBody []byte

	d := boundDispatcher(func(w http.ResponseWriter, r *http.Request) {
		got = r
		gotBody, _ = io.ReadAll(r.Body)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))

		// As in net/http, the header is fixed once written.
		w.Header().Set("X-Late", "1")
	})

	resp, err := d.Do(t.Context(), &Request{
		Method:     http.MethodPost,
		Path:       "/stacks/7/start",
		Query:      url.Values{"endpointId": {"3"}},
		Body:       []byte(`{"a":1}`),
		Credential: APIKeyCredential("ptr_test"),
		RemoteAddr: "192.0.2.10:4242",
		Host:       "portainer.example.com",
	})
	require.NoError(t, err)

	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Empty(t, resp.Header.Get("X-Late"))
	assert.JSONEq(t, `{"ok":true}`, string(resp.Body))

	require.NotNil(t, got)
	assert.Equal(t, http.MethodPost, got.Method)
	assert.Equal(t, "/api/stacks/7/start", got.URL.Path)
	assert.Equal(t, "3", got.URL.Query().Get("endpointId"))
	assert.Equal(t, "/api/stacks/7/start?endpointId=3", got.RequestURI)
	assert.Equal(t, "192.0.2.10:4242", got.RemoteAddr)
	assert.Equal(t, "portainer.example.com", got.Host)
	assert.Equal(t, "application/json", got.Header.Get("Content-Type"))
	assert.Equal(t, "ptr_test", got.Header.Get(portainer.APIKeyHeader))
	assert.JSONEq(t, `{"a":1}`, string(gotBody))
}

func TestDispatcher_Do_forwardsExactlyOneCredential(t *testing.T) {
	t.Parallel()

	// Everything a client could send to smuggle a second identity or a browser
	// context into the call.
	hostile := http.Header{
		"Authorization":       {"Bearer smuggled"},
		"X-Api-Key":           {"smuggled"},
		"x-api-key":           {"smuggled-lowercase"},
		"Cookie":              {portainer.AuthCookieKey + "=smuggled"},
		"Connection":          {"keep-alive, X-Hop"},
		"X-Hop":               {"1"},
		"Keep-Alive":          {"timeout=5"},
		"Proxy-Authorization": {"Basic smuggled"},
		"Te":                  {"trailers"},
		"Trailer":             {"X-T"},
		"Transfer-Encoding":   {"chunked"},
		"Upgrade":             {"websocket"},
		"Origin":              {"https://evil.example"},
		"Sec-Fetch-Site":      {"same-origin"},
		"Sec-Websocket-Key":   {"x"},
		"Host":                {"evil.example"},
		"Content-Length":      {"999"},
		"Accept":              {"application/json"},
		"X-Custom":            {"kept"},
	}

	tests := []struct {
		name       string
		credential Credential
		wantHeader string
		wantValue  string
		wantAbsent string
	}{
		{name: "API key", credential: APIKeyCredential("ptr_real"), wantHeader: portainer.APIKeyHeader, wantValue: "ptr_real", wantAbsent: "Authorization"},
		{name: "bearer token", credential: BearerCredential("jwt"), wantHeader: "Authorization", wantValue: "Bearer jwt", wantAbsent: portainer.APIKeyHeader},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got http.Header

			d := boundDispatcher(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header
			})

			_, err := d.Do(t.Context(), &Request{Path: "/motd", Header: hostile, Credential: tt.credential})
			require.NoError(t, err)

			assert.Equal(t, []string{tt.wantValue}, got.Values(tt.wantHeader))
			assert.Empty(t, got.Values(tt.wantAbsent))
			assert.Equal(t, "application/json", got.Get("Accept"))
			assert.Equal(t, "kept", got.Get("X-Custom"))

			for _, name := range []string{"Cookie", "Connection", "X-Hop", "Keep-Alive", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Origin", "Sec-Fetch-Site", "Sec-Websocket-Key", "Host", "Content-Length"} {
				assert.Empty(t, got.Values(name), name)
			}

			for name := range got {
				assert.NotEqual(t, "x-api-key", name, "non-canonical header key must not survive")
			}
		})
	}
}

func TestDispatcher_Do_rejectsBeforeCallingTheHandler(t *testing.T) {
	t.Parallel()

	credential := APIKeyCredential("ptr_test")

	tests := []struct {
		name    string
		unbound bool
		req     Request
		wantErr error
	}{
		{name: "not bound", unbound: true, req: Request{Path: "/motd", Credential: credential}, wantErr: ErrNotBound},
		{name: "no credential", req: Request{Path: "/motd"}, wantErr: ErrMissingCredential},
		{name: "empty API key", req: Request{Path: "/motd", Credential: APIKeyCredential("")}, wantErr: ErrMissingCredential},
		{name: "empty bearer token", req: Request{Path: "/motd", Credential: BearerCredential("")}, wantErr: ErrMissingCredential},
		{name: "relative path", req: Request{Path: "motd", Credential: credential}, wantErr: ErrInvalidPath},
		{name: "empty path", req: Request{Path: "", Credential: credential}, wantErr: ErrInvalidPath},
		{name: "root path", req: Request{Path: "/", Credential: credential}, wantErr: ErrInvalidPath},
		{name: "parent segment", req: Request{Path: "/stacks/../backup", Credential: credential}, wantErr: ErrInvalidPath},
		{name: "current segment", req: Request{Path: "/stacks/./1", Credential: credential}, wantErr: ErrInvalidPath},
		{name: "empty segment", req: Request{Path: "/stacks//1", Credential: credential}, wantErr: ErrInvalidPath},
		{name: "query in path", req: Request{Path: "/stacks?x=1", Credential: credential}, wantErr: ErrInvalidPath},
		{name: "fragment in path", req: Request{Path: "/stacks#x", Credential: credential}, wantErr: ErrInvalidPath},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d := NewDispatcher()
			if !tt.unbound {
				d.Bind(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Error("the handler must not be called")
				}))
			}

			resp, err := d.Do(t.Context(), &tt.req)
			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, resp)
		})
	}
}

func TestDispatcher_Do_returnsErrorStatusAsResponse(t *testing.T) {
	t.Parallel()

	d := boundDispatcher(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied", http.StatusForbidden)
	})

	resp, err := d.Do(t.Context(), &Request{Path: "/settings", Credential: APIKeyCredential("ptr_test")})
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, "denied\n", string(resp.Body))
}

func TestDispatcher_Do_emptyResponseIs200(t *testing.T) {
	t.Parallel()

	d := boundDispatcher(func(http.ResponseWriter, *http.Request) {})

	resp, err := d.Do(t.Context(), &Request{Path: "/motd", Credential: APIKeyCredential("ptr_test")})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, resp.Body)
}

func TestDispatcher_Do_deadline(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		handler func(release <-chan struct{}) http.HandlerFunc
	}{
		{
			name: "handler that watches the request context",
			handler: func(<-chan struct{}) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					<-r.Context().Done()
				}
			},
		},
		{
			// The deadline must hold even when the handler never looks at the
			// context, and its late writes must be harmless.
			name: "handler that ignores the request context",
			handler: func(release <-chan struct{}) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("X-Early", "1")
					<-release
					w.Header().Set("X-Late", "1")
					w.WriteHeader(http.StatusOK)
					_, err := w.Write([]byte("late"))
					assert.ErrorIs(t, err, http.ErrHandlerTimeout)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			release := make(chan struct{})
			returned := make(chan struct{})

			handler := tt.handler(release)
			d := boundDispatcher(func(w http.ResponseWriter, r *http.Request) {
				defer close(returned)
				handler(w, r)
			}, WithTimeout(50*time.Millisecond))

			start := time.Now()
			resp, err := d.Do(t.Context(), &Request{Path: "/slow", Credential: APIKeyCredential("ptr_test")})

			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Nil(t, resp)
			assert.Less(t, time.Since(start), 5*time.Second)

			close(release)
			<-returned
		})
	}
}

func TestDispatcher_Do_callerCancellation(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})

	d := boundDispatcher(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	})

	ctx, cancel := context.WithCancel(t.Context())

	go func() {
		<-started
		cancel()
	}()

	_, err := d.Do(ctx, &Request{Path: "/slow", Credential: APIKeyCredential("ptr_test")})
	require.ErrorIs(t, err, context.Canceled)
}

func TestDispatcher_Do_responseBodyCap(t *testing.T) {
	t.Parallel()

	const limit = 1024

	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr error
		wantLen int
	}{
		{
			name: "body at the limit is returned",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(strings.Repeat("a", limit)))
			},
			wantLen: limit,
		},
		{
			name: "one byte over the limit",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, err := w.Write([]byte(strings.Repeat("a", limit+1)))
				assert.ErrorIs(t, err, ErrResponseTooLarge)
			},
			wantErr: ErrResponseTooLarge,
		},
		{
			// A follow-style stream: it only ends when the client goes away.
			name: "endless stream is cut off",
			handler: func(w http.ResponseWriter, r *http.Request) {
				chunk := []byte(strings.Repeat("a", 100))

				for r.Context().Err() == nil {
					_, _ = w.Write(chunk)
					w.(http.Flusher).Flush()
				}
			},
			wantErr: ErrResponseTooLarge,
		},
		{
			name: "stream that ignores write errors and the context",
			handler: func(w http.ResponseWriter, r *http.Request) {
				chunk := []byte(strings.Repeat("a", 100))

				for range 100 {
					_, _ = w.Write(chunk)
				}
			},
			wantErr: ErrResponseTooLarge,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d := boundDispatcher(tt.handler, WithMaxResponseBytes(limit), WithTimeout(10*time.Second))

			resp, err := d.Do(t.Context(), &Request{Path: "/logs", Credential: APIKeyCredential("ptr_test")})
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, resp)

				return
			}

			require.NoError(t, err)
			assert.Len(t, resp.Body, tt.wantLen)
		})
	}
}

func TestDispatcher_Do_handlerPanic(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value any
	}{
		{name: "ordinary panic", value: "boom"},
		// The panic logger middleware re-panics this one on purpose.
		{name: "http.ErrAbortHandler", value: http.ErrAbortHandler},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d := boundDispatcher(func(http.ResponseWriter, *http.Request) {
				panic(tt.value)
			})

			resp, err := d.Do(t.Context(), &Request{Path: "/motd", Credential: APIKeyCredential("ptr_test")})
			require.ErrorContains(t, err, "panicked")
			assert.Nil(t, resp)
		})
	}
}

// The dispatcher is bound while the listeners may already be serving: binding
// and calling must not race.
func TestDispatcher_BindConcurrentWithDo(t *testing.T) {
	t.Parallel()

	d := NewDispatcher()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	var wg sync.WaitGroup

	for range 8 {
		wg.Go(func() {
			for range 50 {
				resp, err := d.Do(t.Context(), &Request{Path: "/motd", Credential: APIKeyCredential("ptr_test")})
				if err != nil {
					if !errors.Is(err, ErrNotBound) {
						t.Errorf("unexpected error: %v", err)
					}

					continue
				}

				assert.Equal(t, http.StatusNoContent, resp.StatusCode)
			}
		})
	}

	wg.Go(func() {
		d.Bind(handler)
	})

	wg.Wait()

	resp, err := d.Do(t.Context(), &Request{Path: "/motd", Credential: APIKeyCredential("ptr_test")})
	require.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
}

// Handlers tell a call made through the dispatcher from one that arrived on a
// listener. The mark cannot be forged with a header.
func TestIsInProcess(t *testing.T) {
	t.Parallel()

	var marked bool

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		marked = IsInProcess(r)
	})

	d := boundDispatcher(handler)

	_, err := d.Do(t.Context(), &Request{Path: "/settings", Credential: APIKeyCredential("ptr_test")})
	require.NoError(t, err)
	assert.True(t, marked)

	direct := httptest.NewRequest(http.MethodPut, "/api/settings", nil)
	direct.Header.Set("X-In-Process", "true")

	handler.ServeHTTP(httptest.NewRecorder(), direct)
	assert.False(t, marked)
}

func TestIsRestricted(t *testing.T) {
	t.Parallel()

	for _, restricted := range []bool{false, true} {
		d := boundDispatcher(func(w http.ResponseWriter, r *http.Request) {
			assert.True(t, IsInProcess(r))
			assert.Equal(t, restricted, IsRestricted(r))
		})

		_, err := d.Do(t.Context(), &Request{Method: http.MethodGet, Path: "/status", Credential: APIKeyCredential("ptr_test"), Restricted: restricted})
		require.NoError(t, err)
	}

	assert.False(t, IsRestricted(httptest.NewRequest(http.MethodGet, "/", nil)))
}

func TestDispatcher_Do_timeoutOfTheRequest(t *testing.T) {
	t.Parallel()

	d := boundDispatcher(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}, WithTimeout(time.Hour))

	_, err := d.Do(t.Context(), &Request{Method: http.MethodGet, Path: "/status", Credential: APIKeyCredential("ptr_test"), Timeout: 20 * time.Millisecond})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestDispatcher_Do_allowPartial(t *testing.T) {
	t.Parallel()

	d := boundDispatcher(func(w http.ResponseWriter, r *http.Request) {
		for range 10 {
			if _, err := w.Write([]byte("12345678")); err != nil {
				return
			}
		}
	}, WithMaxResponseBytes(20))

	request := &Request{Method: http.MethodGet, Path: "/status", Credential: APIKeyCredential("ptr_test"), AllowPartial: true}
	response, err := d.Do(t.Context(), request)
	require.NoError(t, err)
	assert.True(t, response.Partial)
	assert.Equal(t, "12345678123456781234", string(response.Body))

	request.AllowPartial = false
	_, err = d.Do(t.Context(), request)
	require.ErrorIs(t, err, ErrResponseTooLarge)
}
