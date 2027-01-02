package mcpoauth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/portainer/portainer/api/crypto"
	"github.com/portainer/portainer/pkg/libhttp/ssrf"

	"github.com/segmentio/encoding/json"
	"golang.org/x/sync/singleflight"
)

const (
	documentTimeout  = 5 * time.Second
	documentMaxBytes = 16 << 10

	documentMinTTL     = 5 * time.Minute
	documentMaxTTL     = 24 * time.Hour
	documentFailureTTL = time.Minute
	// A document that was valid stays usable for this long after it should
	// have been fetched again, when it cannot be: the fetch limit is
	// reached, or the host does not answer.
	documentStaleFor = 24 * time.Hour
	// Valid documents and failures are remembered apart, so that asking for
	// many addresses that fail cannot push out a document that is in use.
	documentCacheSize = 256
	failureCacheSize  = 1024

	// Fetches leave this server for hosts on the allowed list. The limit
	// bounds what a caller can make it send, whatever address it comes from.
	documentFetchesPerMinute = 30
)

var (
	// ErrDocumentHostNotAllowed is returned for a client document on a host
	// that is not on the list of the settings.
	ErrDocumentHostNotAllowed = errors.New("client metadata documents are not accepted from this host")
	// ErrDocumentUnavailable is returned when a client document cannot be
	// fetched or is not valid.
	ErrDocumentUnavailable = errors.New("the client metadata document could not be used")
	// ErrTooManyDocumentFetches is returned when the fetch limit is reached.
	ErrTooManyDocumentFetches = errors.New("too many client metadata documents are being fetched, try again in a moment")

	errAddressNotAllowed = errors.New("address not allowed")
)

// DocumentFetcher fetches client ID metadata documents
// (draft-ietf-oauth-client-id-metadata-document) and remembers them.
//
// The address of a document is chosen by whoever sends an authorization
// request, so a fetch is a request this server makes on behalf of a stranger.
// It is bounded in every direction: only HTTPS on the default port, only
// hosts on the administrator's list, only addresses that are public once the
// name is resolved (checked on the address that is dialled, so a name that
// resolves to an internal address, or changes between lookups, gets nowhere),
// no redirects, no proxy, a short deadline and a small body.
type DocumentFetcher struct {
	client *http.Client
	now    func() time.Time

	// checkURL is replaced in tests, which serve documents from a loopback
	// address on a port of their own.
	checkURL func(*url.URL) error

	// flights makes callers that ask for the same document at the same time
	// wait for one fetch.
	flights singleflight.Group

	mu       sync.Mutex
	valid    map[string]validDocument
	failures map[string]failedDocument
	// fetches counts the fetches of the minute that started at windowStart.
	fetches     int
	windowStart time.Time
}

// validDocument is a document that was fetched and accepted.
type validDocument struct {
	client *Client
	// fresh is until when it is used without asking the host again.
	fresh time.Time
	// retry is the earliest time of the next fetch after a failed one.
	retry time.Time
}

// usable tells whether the document may still stand in for a fetch that
// cannot be made.
func (d validDocument) usable(now time.Time) bool {
	return d.client != nil && now.Before(d.fresh.Add(documentStaleFor))
}

type failedDocument struct {
	err     error
	expires time.Time
}

// NewDocumentFetcher creates a fetcher that reaches public addresses only.
//
// The transport is the one Portainer builds for destinations a user can
// influence, so the administrator's outbound policy applies as well; the
// rule that the address must be public is added in front of it and does not
// depend on that policy being switched on. No proxy is used: behind a proxy
// the address that is reached could not be checked here. An instance without
// direct outbound HTTPS uses registered clients.
func NewDocumentFetcher() *DocumentFetcher {
	transport := ssrf.NewTransport(crypto.CreateTLSConfiguration(false))
	transport.Proxy = nil
	// The dialer of ssrf.NewTransport is kept and gets a check in front of it.
	transport.DialContext = (&publicDialer{dial: transport.DialContext}).DialContext //nolint:gocritic
	transport.TLSHandshakeTimeout = documentTimeout
	transport.ResponseHeaderTimeout = documentTimeout
	transport.MaxResponseHeaderBytes = 16 << 10
	transport.DisableKeepAlives = true

	return newDocumentFetcher(transport)
}

func newDocumentFetcher(transport http.RoundTripper) *DocumentFetcher {
	return &DocumentFetcher{
		client: &http.Client{
			Transport: transport,
			Timeout:   documentTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		now:      time.Now,
		checkURL: checkDocumentURL,
		valid:    map[string]validDocument{},
		failures: map[string]failedDocument{},
	}
}

// checkDocumentURL applies the rules of the draft to a client ID: https, a
// path, no fragment, no credentials, no dot segments; and ours: no port.
func checkDocumentURL(u *url.URL) error {
	switch {
	case u.Scheme != "https":
		return errors.New("the address must use https")
	case u.User != nil:
		return errors.New("the address must not hold credentials")
	case u.Fragment != "" || u.RawFragment != "":
		return errors.New("the address must not have a fragment")
	case u.Port() != "":
		return errors.New("the address must not name a port")
	case u.Path == "" || u.Path == "/":
		return errors.New("the address must have a path")
	}

	for segment := range strings.SplitSeq(u.EscapedPath(), "/") {
		if segment == "." || segment == ".." {
			return errors.New("the address must not hold dot segments")
		}
	}

	return nil
}

// Fetch returns the client a client ID metadata document describes.
//
// inUse tells whether a user has connected the client. It is only asked when
// the document is not known and the fetches of the minute are used up: after
// a restart nothing is known, and anyone could keep the clients that are in
// use from signing in by using them up. Such a client is fetched regardless of
// the limit. That stays bounded, because users decide which clients are in
// use, one document is fetched once at a time, and the result, a failure
// included, is remembered.
func (f *DocumentFetcher) Fetch(ctx context.Context, clientID string, allowedHosts []string, inUse func() bool) (*Client, error) {
	if len(clientID) > maxClientIDLen {
		return nil, ErrUnknownClient
	}

	u, err := url.Parse(clientID)
	if err != nil || strings.Contains(clientID, "#") {
		return nil, ErrUnknownClient
	}

	if err := f.checkURL(u); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnknownClient, err)
	}

	// The list is read at every call: a host that was removed stops working
	// at once, cached or not.
	if !slices.Contains(allowedHosts, strings.ToLower(u.Hostname())) {
		return nil, ErrDocumentHostNotAllowed
	}

	if client, known, err := f.lookup(clientID); known {
		return client, err
	}

	// The fetch serves everyone who waits for it, so it does not end with the
	// request of the one who came first; it has a deadline of its own.
	ctx = context.WithoutCancel(ctx)

	client, err, _ := f.flights.Do(clientID, func() (any, error) {
		return f.fetchAndRemember(ctx, clientID, inUse)
	})
	if err != nil {
		return nil, err
	}

	return client.(*Client), nil
}

// lookup answers from memory: a document that needs no fetch now, or a
// failure that is too recent to try again.
func (f *DocumentFetcher) lookup(clientID string) (client *Client, known bool, err error) {
	now := f.now()

	f.mu.Lock()
	defer f.mu.Unlock()

	document := f.valid[clientID]
	if document.usable(now) && (now.Before(document.fresh) || now.Before(document.retry)) {
		return document.client, true, nil
	}

	if failure, ok := f.failures[clientID]; ok && failure.expires.After(now) {
		return nil, true, failure.err
	}

	return nil, false, nil
}

// takeFetch takes one fetch from the budget of the minute.
func (f *DocumentFetcher) takeFetch() bool {
	now := f.now()

	f.mu.Lock()
	defer f.mu.Unlock()

	if now.Sub(f.windowStart) >= time.Minute {
		f.windowStart, f.fetches = now, 0
	}

	if f.fetches >= documentFetchesPerMinute {
		return false
	}

	f.fetches++

	return true
}

func (f *DocumentFetcher) fetchAndRemember(ctx context.Context, clientID string, inUse func() bool) (*Client, error) {
	// A fetch that ended after this caller looked may have answered already.
	if client, known, err := f.lookup(clientID); known {
		return client, err
	}

	now := f.now()

	f.mu.Lock()
	known := f.valid[clientID]
	f.mu.Unlock()

	isKnown := known.usable(now)

	if !f.takeFetch() {
		// The limit is shared by everyone and anyone can use it up. A client
		// whose document was accepted before is not kept out by that.
		if isKnown {
			return known.client, nil
		}

		if !inUse() {
			return nil, ErrTooManyDocumentFetches
		}
	}

	client, ttl, err := f.fetch(ctx, clientID)

	f.mu.Lock()
	defer f.mu.Unlock()

	if err != nil {
		err = fmt.Errorf("%w: %w", ErrDocumentUnavailable, err)

		// The host fails or the document is not acceptable right now. A
		// document that was accepted before keeps standing in, for a bounded
		// time, and the host is asked again later.
		if isKnown {
			known.retry = now.Add(documentFailureTTL)
			f.valid[clientID] = known

			return known.client, nil
		}

		delete(f.valid, clientID)

		if len(f.failures) >= failureCacheSize {
			for key, failure := range f.failures {
				if !failure.expires.After(now) {
					delete(f.failures, key)
				}
			}

			// Still full: forget the failures, which only costs a fetch.
			if len(f.failures) >= failureCacheSize {
				clear(f.failures)
			}
		}

		f.failures[clientID] = failedDocument{err: err, expires: now.Add(documentFailureTTL)}

		return nil, err
	}

	delete(f.failures, clientID)

	if _, replaces := f.valid[clientID]; !replaces && len(f.valid) >= documentCacheSize {
		oldest, oldestFresh := "", time.Time{}

		for key, document := range f.valid {
			if !document.usable(now) {
				delete(f.valid, key)

				continue
			}

			if oldest == "" || document.fresh.Before(oldestFresh) {
				oldest, oldestFresh = key, document.fresh
			}
		}

		// Only documents that were fetched and accepted are here, from the
		// hosts the administrator allows: when there are really this many,
		// the one confirmed longest ago makes room.
		if len(f.valid) >= documentCacheSize {
			delete(f.valid, oldest)
		}
	}

	f.valid[clientID] = validDocument{client: client, fresh: now.Add(ttl)}

	return client, nil
}

func (f *DocumentFetcher) fetch(ctx context.Context, clientID string) (*Client, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, documentTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, 0, err
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Portainer")

	resp, err := f.client.Do(req)
	if err != nil {
		return nil, 0, errors.New("the document could not be fetched")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("the host answered with status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, documentMaxBytes+1))
	if err != nil {
		return nil, 0, errors.New("the document could not be read")
	}

	if len(body) > documentMaxBytes {
		return nil, 0, fmt.Errorf("the document is larger than %d bytes", documentMaxBytes)
	}

	var document struct {
		ClientID                string   `json:"client_id"`
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
	}

	if err := json.Unmarshal(body, &document); err != nil {
		return nil, 0, errors.New("the document is not JSON")
	}

	name := cleanClientName(document.ClientName)

	switch {
	case document.ClientID != clientID:
		// A document that names another client would let its host speak for
		// that client.
		return nil, 0, errors.New("the client_id in the document is not the address it was fetched from")
	case name == "":
		return nil, 0, errors.New("the document has no client_name")
	case len(document.RedirectURIs) == 0 || len(document.RedirectURIs) > maxRedirectURIs:
		return nil, 0, fmt.Errorf("the document must list between 1 and %d redirect_uris", maxRedirectURIs)
	case document.TokenEndpointAuthMethod != "" && document.TokenEndpointAuthMethod != "none":
		return nil, 0, errors.New("only public clients are supported (token_endpoint_auth_method none)")
	case len(document.GrantTypes) > 0 && !slices.Contains(document.GrantTypes, "authorization_code"):
		return nil, 0, errors.New("the client does not use the authorization code grant")
	case len(document.ResponseTypes) > 0 && !slices.Contains(document.ResponseTypes, "code"):
		return nil, 0, errors.New("the client does not use the code response type")
	}

	for _, redirectURI := range document.RedirectURIs {
		if err := ValidateRedirectURI(redirectURI); err != nil {
			return nil, 0, err
		}
	}

	return &Client{ID: clientID, Name: name, RedirectURIs: document.RedirectURIs, Kind: ClientDocument}, documentTTL(resp.Header), nil
}

// documentTTL is how long the response says it may be kept, within bounds.
func documentTTL(header http.Header) time.Duration {
	ttl := documentMinTTL

	for directive := range strings.SplitSeq(header.Get("Cache-Control"), ",") {
		directive = strings.ToLower(strings.TrimSpace(directive))

		if value, ok := strings.CutPrefix(directive, "max-age="); ok {
			if seconds, err := strconv.Atoi(strings.Trim(value, `"`)); err == nil {
				ttl = time.Duration(seconds) * time.Second
			}
		}

		if directive == "no-store" || directive == "no-cache" {
			return documentMinTTL
		}
	}

	return min(max(ttl, documentMinTTL), documentMaxTTL)
}

// publicDialer resolves a name and connects to the first of its addresses
// that is public. The decision is made on the address that is dialled.
type publicDialer struct {
	// resolver is replaced in tests; nil is the resolver of the system.
	resolver *net.Resolver
	dial     func(ctx context.Context, network, address string) (net.Conn, error)
}

func (d *publicDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}

	addresses, err := cmp.Or(d.resolver, net.DefaultResolver).LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}

	for _, candidate := range addresses {
		if !isPublicAddress(candidate.IP) {
			continue
		}

		return d.dial(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
	}

	return nil, errAddressNotAllowed
}

var nonPublicNetworks = mustParseCIDRs(
	"0.0.0.0/8",       // this network
	"100.64.0.0/10",   // carrier-grade NAT, also used by overlay networks
	"192.0.0.0/24",    // protocol assignments
	"192.0.2.0/24",    // documentation
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"240.0.0.0/4",     // reserved
	"64:ff9b::/96",    // NAT64: maps to IPv4, internal addresses included
	"64:ff9b:1::/48",  // local NAT64
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4: embeds an IPv4 address
)

func mustParseCIDRs(cidrs ...string) []*net.IPNet {
	networks := make([]*net.IPNet, 0, len(cidrs))

	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			panic(err)
		}

		networks = append(networks, network)
	}

	return networks
}

// isPublicAddress refuses everything that is not a routable unicast address:
// loopback, private ranges (also the IPv6 unique local ones), link-local
// (where cloud metadata services live), unspecified, multicast, and the
// special ranges above. IPv4-mapped IPv6 addresses are judged as IPv4.
func isPublicAddress(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}

	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || !ip.IsGlobalUnicast() {
		return false
	}

	for _, network := range nonPublicNetworks {
		if network.Contains(ip) {
			return false
		}
	}

	return true
}
