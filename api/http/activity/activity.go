// Package activity records the requests that change something or hand something out.
package activity

import (
	"bufio"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/http/inprocess"
	"github.com/portainer/portainer/pkg/libhttp"

	"github.com/rs/zerolog/log"
)

const apiPrefix = "/api"

// WarningHeader holds a warning for the user about a request that was carried out, as a
// URI component, because a header can't hold every character.
const WarningHeader = "X-Portainer-Warning"

var (
	environmentPath = regexp.MustCompile(`^/(?:endpoints|docker|kubernetes)/(\d+)(?:/|$)`)

	// webhookPath matches the calls whose path is a secret. Their other methods have
	// the ID of the webhook in that place.
	webhookPath = regexp.MustCompile(`^(/stacks/webhooks|/webhooks)/[^/]+`)

	// sensitiveRead matches the reads that hand out a session, a credential or files.
	sensitiveRead = regexp.MustCompile(`^/websocket/|^/kubernetes/config|^/stacks/\d+/webhook_secret$|/docker(?:/.*)?(?:/archive|/export|/images/get|/images/.+/get)$`)
)

// Record returns a handler that records the requests to next. The headers and the query
// are never recorded: they can hold secrets. The body is only recorded if the settings
// say so, and with its text masked.
func Record(next http.Handler, service *audit.Service, dataStore dataservices.DataStore, trustedProxies []*net.IPNet) http.Handler {
	if service == nil {
		return next
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, isAPI := strings.CutPrefix(r.URL.Path, apiPrefix)
		viaMCP := inprocess.IsInProcess(r)

		if !isAPI || !viaMCP && !isRecorded(r.Method, path) {
			next.ServeHTTP(w, r)

			return
		}

		// Before the request, which may delete the environment
		entry := audit.ActivityLog{
			Context: environmentName(r, path, dataStore),
			Origin:  libhttp.ClientIP(r, trustedProxies),
			Tool:    inprocess.Tool(r),
		}

		// Also before the request, which may be the one that turns it off
		var body []byte
		if recordsValues(dataStore) {
			body = readBody(r)
		}

		isWebhook := false
		if r.Method == http.MethodPost {
			if match := webhookPath.FindStringSubmatch(path); match != nil {
				isWebhook = true
				path = match[1] + "/{token}"
			}
		}
		entry.Action = r.Method + " " + path

		ctx, actor := audit.WithActor(r.Context())
		if isWebhook {
			// The deployment that the call starts goes on after the response
			ctx = audit.WithAutomation(ctx, service, audit.ChannelWebhook)
		}

		identify := func(entry *audit.ActivityLog) bool {
			switch {
			case actor.Token != nil:
				entry.UserID = actor.Token.ID
				entry.Username = actor.Token.Username
				entry.APIKeyID = actor.Token.APIKeyID
				entry.APIKeyName = actor.Token.APIKeyName
				entry.Channel = channelOf(actor.Token, viaMCP)
			case isWebhook:
				entry.Channel = audit.ChannelWebhook
			default:
				// Nobody is signed in: a sign-in, which has its own log, an Edge
				// agent, or a request that was refused.
				return false
			}

			return true
		}

		ctx, request := audit.WithRequest(ctx, service, func(event *audit.ActivityLog) bool {
			event.Origin, event.Tool = entry.Origin, entry.Tool

			return identify(event)
		})

		recorder := &statusRecorder{ResponseWriter: w, warnings: request.Warnings}

		recorder.done = func(status int) {
			entry.Status = status

			if !identify(&entry) {
				return
			}

			// Refused for their number, they would fill the log
			if actor.Token == nil && (status == http.StatusNotFound || status == http.StatusTooManyRequests) {
				return
			}

			entry.Values = describe(body)
			service.RecordActivity(entry)
		}

		// Deferred, because a proxy ends an interrupted response with a panic
		defer recorder.finish()

		next.ServeHTTP(recorder, r.WithContext(ctx))
	})
}

func recordsValues(dataStore dataservices.DataStore) bool {
	enabled := false
	if err := dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		settings, err := tx.Settings().Settings()
		if err == nil {
			enabled = settings.RecordActivityValues
		}

		return err
	}); err != nil {
		log.Warn().Err(err).Msg("failed to read whether the activity log records values")
	}

	return enabled
}

func isRecorded(method, path string) bool {
	// The endpoint itself: each tool call that it carries is a request of its own
	if path == "/mcp" {
		return false
	}

	switch method {
	case http.MethodGet, http.MethodHead:
		return sensitiveRead.MatchString(path)
	case http.MethodOptions:
		return false
	}

	// A question that the UI asks all the time
	return !strings.HasSuffix(path, "/selfsubjectaccessreviews")
}

func channelOf(token *portainer.ScopedTokenData, viaMCP bool) audit.Channel {
	switch {
	case viaMCP:
		return audit.ChannelMCP
	case token.APIKeyID != 0:
		return audit.ChannelAPI
	case token.Scope == portainer.KubeconfigTokenScope:
		return audit.ChannelKubeconfig
	default:
		return audit.ChannelUI
	}
}

func environmentName(r *http.Request, path string, dataStore dataservices.DataStore) string {
	id := r.URL.Query().Get("endpointId")
	if match := environmentPath.FindStringSubmatch(path); match != nil {
		id = match[1]
	}

	environmentID, err := strconv.Atoi(id)
	if err != nil {
		return ""
	}

	name := ""
	if err := dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		environment, err := tx.Endpoint().Endpoint(portainer.EndpointID(environmentID))
		if err == nil {
			name = environment.Name
		}

		return err
	}); err != nil {
		// Such as an ID that does not exist. The path is recorded anyway.
		log.Debug().Err(err).Int("environment_id", environmentID).Msg("no environment name for the activity log")
	}

	return name
}

// statusRecorder reports the status of a response once. It passes on flushing and
// hijacking, without which streams and consoles do not work.
type statusRecorder struct {
	http.ResponseWriter
	status   int
	done     func(status int)
	warnings func() []string
}

func (w *statusRecorder) WriteHeader(status int) {
	// An informational status is followed by the real one
	if w.status == 0 && status >= http.StatusOK {
		w.status = status
		w.writeWarnings()
	}

	w.ResponseWriter.WriteHeader(status)
}

func (w *statusRecorder) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
		w.writeWarnings()
	}

	return w.ResponseWriter.Write(data)
}

func (w *statusRecorder) writeWarnings() {
	if w.warnings == nil {
		return
	}

	if warnings := w.warnings(); len(warnings) > 0 {
		w.Header().Set(WarningHeader, url.PathEscape(strings.Join(warnings, " ")))
	}
}

func (w *statusRecorder) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusRecorder) Flush() {
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffer, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		// Recorded now and not when the session ends
		w.status = http.StatusSwitchingProtocols
		w.finish()
	}

	return conn, buffer, err
}

func (w *statusRecorder) finish() {
	if w.done == nil {
		return
	}

	done := w.done
	w.done = nil

	if w.status == 0 {
		w.status = http.StatusOK
	}

	done(w.status)
}
