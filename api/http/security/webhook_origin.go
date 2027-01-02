package security

import (
	"errors"
	"net"
	"net/http"
	"slices"

	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/pkg/libhttp"
	httperror "github.com/portainer/portainer/pkg/libhttp/error"
)

var (
	errWebhookPublicClient  = errors.New("webhook calls are accepted from private networks only")
	errWebhookUnknownClient = errors.New("webhook calls are accepted from private networks only, and the address of the client behind the reverse proxy is not known: declare the proxy in --trusted-proxies")
)

// CheckWebhookOrigin refuses a webhook call from a public address when the settings
// accept calls from private networks only.
func CheckWebhookOrigin(r *http.Request, dataStore dataservices.DataStore, trustedProxies []*net.IPNet) *httperror.HandlerError {
	privateOnly := false
	if err := dataStore.ViewTx(func(tx dataservices.DataStoreTx) error {
		settings, err := tx.Settings().Settings()
		if err == nil {
			privateOnly = settings.WebhooksFromPrivateNetworksOnly
		}

		return err
	}); err != nil {
		return httperror.InternalServerError("Unable to retrieve the settings from the database", err)
	}

	if !privateOnly {
		return nil
	}

	// Behind a proxy that is not declared, every call seems to come from the address
	// of the proxy, which is usually private.
	if libhttp.IsTrustedProxy(libhttp.ParseRequestIP(r.RemoteAddr), trustedProxies) != isForwarded(r) {
		return httperror.Forbidden("Webhook call refused", errWebhookUnknownClient)
	}

	client := net.ParseIP(libhttp.ClientIP(r, trustedProxies))
	if client == nil || !client.IsPrivate() && !client.IsLoopback() && !client.IsLinkLocalUnicast() {
		return httperror.Forbidden("Webhook call refused", errWebhookPublicClient)
	}

	return nil
}

// IsForwardedByUndeclaredProxy tells whether a request came through a reverse
// proxy that is not in --trusted-proxies. All the clients behind such a proxy
// have its address, and share what is limited per address.
func IsForwardedByUndeclaredProxy(r *http.Request, trustedProxies []*net.IPNet) bool {
	return isForwarded(r) && !libhttp.IsTrustedProxy(libhttp.ParseRequestIP(r.RemoteAddr), trustedProxies)
}

func isForwarded(r *http.Request) bool {
	return slices.ContainsFunc([]string{"X-Forwarded-For", "Forwarded", "X-Real-Ip"}, func(name string) bool {
		return r.Header.Get(name) != ""
	})
}
