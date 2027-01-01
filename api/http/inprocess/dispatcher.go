// Package inprocess executes API operations against the server's own handler
// chain without going through the network.
//
// A call is an ordinary *http.Request served by the same wrapped handler that
// the listeners use, so CSRF protection, the offline gate and the bouncer's
// authentication and authorization apply exactly as they do for a remote
// client. Nothing is taken from an outer request implicitly: the caller's
// credential, remote address and host are passed explicitly.
package inprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	portainer "github.com/portainer/portainer/api"

	"github.com/rs/zerolog/log"
)

const (
	// DefaultTimeout bounds one in-process call.
	DefaultTimeout = 120 * time.Second
	// DefaultMaxResponseBytes bounds the buffered response body of one call.
	DefaultMaxResponseBytes int64 = 10 << 20

	apiPrefix           = "/api"
	authorizationHeader = "Authorization"
)

var (
	// ErrNotBound is returned when a call is made before Bind.
	ErrNotBound = errors.New("in-process dispatcher is not bound to a handler")
	// ErrMissingCredential is returned when a call carries no credential.
	ErrMissingCredential = errors.New("in-process call has no credential")
	// ErrInvalidPath is returned when the operation path is not a clean absolute path.
	ErrInvalidPath = errors.New("in-process call has an invalid path")
	// ErrResponseTooLarge is returned when the response body exceeds the limit.
	ErrResponseTooLarge = errors.New("in-process response exceeds the size limit")
)

// droppedHeaders are never forwarded from Request.Header: credentials are set
// from Request.Credential only, cookies would let the bouncer fall back to a
// browser session, and the rest are hop-by-hop or describe a browser context
// that does not exist for an in-process call.
var droppedHeaders = map[string]bool{
	"Authorization":       true,
	"Connection":          true,
	"Content-Length":      true,
	"Cookie":              true,
	"Host":                true,
	"Keep-Alive":          true,
	"Origin":              true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	http.CanonicalHeaderKey(portainer.APIKeyHeader): true,
}

type originContextKey struct{}

type toolContextKey struct{}

type restrictedContextKey struct{}

// IsInProcess reports whether the request was made through a Dispatcher, that
// is on behalf of a caller that does not talk to the API itself, such as a
// model driving the MCP endpoint. A handler uses it to refuse changes by which
// such a caller would widen its own access. The mark travels in the request
// context and cannot be set from outside the process.
func IsInProcess(r *http.Request) bool {
	marked, _ := r.Context().Value(originContextKey{}).(bool)

	return marked
}

// IsRestricted reports whether the request was made through a Dispatcher for a
// caller that an administrator has put under additional protection: it must
// not change who can authenticate and how, nor obtain a credential.
func IsRestricted(r *http.Request) bool {
	restricted, _ := r.Context().Value(restrictedContextKey{}).(bool)

	return restricted
}

// Tool returns the name of the tool for which the request was made through a
// Dispatcher. It is empty for any other request.
func Tool(r *http.Request) string {
	tool, _ := r.Context().Value(toolContextKey{}).(string)

	return tool
}

// Credential is the single authentication header forwarded with a call. The
// bouncer rejects a request that carries both an API key and an Authorization
// header, so a call can hold only one.
type Credential struct {
	header string
	value  string
}

// APIKeyCredential authenticates a call with a Portainer API key.
func APIKeyCredential(key string) Credential {
	if key == "" {
		return Credential{}
	}

	return Credential{header: portainer.APIKeyHeader, value: key}
}

// BearerCredential authenticates a call with a Portainer JWT.
func BearerCredential(token string) Credential {
	if token == "" {
		return Credential{}
	}

	return Credential{header: authorizationHeader, value: "Bearer " + token}
}

// Fingerprint identifies the credential without revealing it, for keeping
// per-caller state.
func (c Credential) Fingerprint() string {
	sum := sha256.Sum256([]byte(c.header + "\x00" + c.value))

	return hex.EncodeToString(sum[:])
}

// IsZero reports whether the credential is empty.
func (c Credential) IsZero() bool {
	return c.header == "" || c.value == ""
}

// Request describes one API operation.
type Request struct {
	Method string
	// Path is the operation path as written in the API specification, without
	// the "/api" prefix, for example "/system/status". Path parameters must
	// already be substituted; it is not percent-decoded.
	Path  string
	Query url.Values
	// Header holds additional request headers such as Content-Type.
	// Credential, cookie, hop-by-hop and browser context headers are dropped.
	Header http.Header
	Body   []byte
	// Credential is the caller's credential. It is required.
	Credential Credential
	// RemoteAddr and Host are those of the request on whose behalf the call is
	// made, so that per-client behaviour such as rate limiting keeps working.
	RemoteAddr string
	Host       string
	// Tool is the name of the tool that makes the call, for the activity log.
	Tool string
	// Restricted marks the request for IsRestricted.
	Restricted bool
	// Timeout replaces the deadline of the dispatcher when it is positive.
	Timeout time.Duration
	// AllowPartial returns the beginning of a response body that exceeds the
	// size limit instead of ErrResponseTooLarge.
	AllowPartial bool
}

// Response is the buffered result of a call.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	// Partial is set when Body is only the beginning of the response.
	Partial bool
}

// Dispatcher serves requests with a handler that is bound after construction.
// The handler chain is only complete once every handler exists, including the
// ones that hold the dispatcher, hence the late binding.
type Dispatcher struct {
	handler          atomic.Pointer[http.Handler]
	timeout          time.Duration
	maxResponseBytes int64
}

// Option configures a Dispatcher.
type Option func(*Dispatcher)

// WithTimeout sets the deadline applied to each call.
func WithTimeout(timeout time.Duration) Option {
	return func(d *Dispatcher) {
		d.timeout = timeout
	}
}

// WithMaxResponseBytes sets the response body limit applied to each call.
func WithMaxResponseBytes(limit int64) Option {
	return func(d *Dispatcher) {
		d.maxResponseBytes = limit
	}
}

// NewDispatcher creates an unbound dispatcher.
func NewDispatcher(opts ...Option) *Dispatcher {
	d := &Dispatcher{
		timeout:          DefaultTimeout,
		maxResponseBytes: DefaultMaxResponseBytes,
	}

	for _, opt := range opts {
		opt(d)
	}

	return d
}

// Timeout returns the deadline applied to each call.
func (d *Dispatcher) Timeout() time.Duration {
	return d.timeout
}

// Bind sets the handler that serves the calls. It is safe to call
// concurrently with Do.
func (d *Dispatcher) Bind(handler http.Handler) {
	d.handler.Store(&handler)
}

// Do executes the request and returns the buffered response. A non-2xx status
// is a response, not an error: errors are returned only when no complete
// response could be produced.
func (d *Dispatcher) Do(ctx context.Context, req *Request) (*Response, error) {
	handler := d.handler.Load()
	if handler == nil {
		return nil, ErrNotBound
	}

	timeout := d.timeout
	if req.Timeout > 0 {
		timeout = req.Timeout
	}

	ctx, cancel := context.WithTimeout(context.WithValue(ctx, originContextKey{}, true), timeout)
	defer cancel()

	ctx = context.WithValue(ctx, toolContextKey{}, req.Tool)
	ctx = context.WithValue(ctx, restrictedContextKey{}, req.Restricted)

	r, err := newHTTPRequest(ctx, req)
	if err != nil {
		return nil, err
	}

	w := newResponseBuffer(d.maxResponseBytes, cancel)
	done := make(chan error, 1)

	// The handler runs in its own goroutine so that the deadline also holds
	// for handlers that do not watch the request context.
	go func() {
		defer func() {
			if p := recover(); p != nil {
				log.Error().Interface("panic", p).Str("method", r.Method).Str("url", r.URL.Path).Msg("in-process handler panicked")
				done <- fmt.Errorf("in-process handler panicked: %v", p)
			}
		}()

		(*handler).ServeHTTP(w, r)
		done <- nil
	}()

	completed := false

	select {
	case err = <-done:
		completed = err == nil
	case <-ctx.Done():
		err = ctx.Err()
	}

	resp, tooLarge := w.finish(completed)
	if tooLarge {
		if req.AllowPartial {
			return w.partial(), nil
		}

		return nil, fmt.Errorf("%s %s: %w (%d bytes)", req.Method, req.Path, ErrResponseTooLarge, d.maxResponseBytes)
	}

	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", req.Method, req.Path, err)
	}

	return resp, nil
}

func newHTTPRequest(ctx context.Context, req *Request) (*http.Request, error) {
	if req.Credential.IsZero() {
		return nil, ErrMissingCredential
	}

	if !validPath(req.Path) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidPath, req.Path)
	}

	target := apiPrefix + req.Path
	if len(req.Query) > 0 {
		target += "?" + req.Query.Encode()
	}

	u, err := url.ParseRequestURI(target)
	if err != nil {
		return nil, fmt.Errorf("%w: %q", ErrInvalidPath, req.Path)
	}

	method := req.Method
	if method == "" {
		method = http.MethodGet
	}

	r, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(req.Body))
	if err != nil {
		return nil, err
	}

	// http.NewRequest builds a client request and leaves the server-side
	// fields empty. The admin monitor, the file handler and the Kubernetes
	// proxy transport read RequestURI.
	r.RequestURI = u.RequestURI()
	r.RemoteAddr = req.RemoteAddr
	r.Host = req.Host

	r.Header = forwardableHeaders(req.Header)
	r.Header.Set(req.Credential.header, req.Credential.value)

	if len(req.Body) > 0 && r.Header.Get("Content-Type") == "" {
		r.Header.Set("Content-Type", "application/json")
	}

	return r, nil
}

// validPath accepts an absolute path with no empty, "." or ".." segment. It
// sees the path before it is percent-decoded, so it says nothing about an
// encoded separator inside a segment: whoever substitutes path parameters has
// to keep "/" and "%" out of their values.
func validPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#") {
		return false
	}

	for segment := range strings.SplitSeq(strings.TrimSuffix(p[1:], "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}

	return true
}

func forwardableHeaders(in http.Header) http.Header {
	out := make(http.Header, len(in)+2)

	// Headers named by Connection are hop-by-hop as well.
	named := map[string]bool{}
	for _, value := range in.Values("Connection") {
		for name := range strings.SplitSeq(value, ",") {
			named[http.CanonicalHeaderKey(strings.TrimSpace(name))] = true
		}
	}

	for name, values := range in {
		name = http.CanonicalHeaderKey(name)
		if droppedHeaders[name] || named[name] || strings.HasPrefix(name, "Sec-") {
			continue
		}

		out[name] = append([]string(nil), values...)
	}

	return out
}
