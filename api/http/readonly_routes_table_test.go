package http

import "github.com/portainer/portainer/api/http/security"

// routeClass says what a GET on a route is for a read-only API key.
type routeClass string

const (
	// read returns information and changes nothing but bookkeeping.
	read routeClass = "read"
	// proxied forwards to the Docker, Kubernetes, Azure or agent API of an
	// environment: a GET is a read, except for the sessions and relays that
	// the read-only check refuses by path (see TestReadOnly_proxies).
	proxied routeClass = "proxied"
	// public is served without authentication: the read-only check does not
	// run, and the route gives a key nothing that it gives nobody.
	public routeClass = "public"
	// notBehindBouncer is a route that no request reaches through the
	// bouncer: shadowed by the top-level handler, or served without it.
	notBehindBouncer routeClass = "notBehindBouncer"

	// credential hands out something that authenticates.
	credential routeClass = "credential"
	// session opens a console, exec or attach session.
	session routeClass = "session"
	// writes changes stored configuration although it is a GET.
	writes routeClass = "writes"
	// relay sends the request on to a service that the caller names.
	relay routeClass = "relay"
)

func (c routeClass) decision() string {
	switch c {
	case credential:
		return security.ErrReadOnlyCredential.Error()
	case session:
		return security.ErrReadOnlySession.Error()
	case writes:
		return security.ErrReadOnlyWrites.Error()
	case relay:
		return security.ErrReadOnlyRelay.Error()
	default:
		return decisionRead
	}
}

// readOnlyRoutes classifies every registered route that accepts GET, by its
// path below the server. A route that is added has to be added here, with a
// decision: does a GET on it only read?
var readOnlyRoutes = map[string]routeClass{
	"/api/auth/oauth/login":                                                       public,
	"/.well-known/oauth-authorization-server":                                     public, // discovery of the MCP authorization server, at the host root
	"/.well-known/oauth-protected-resource":                                       public,
	"/.well-known/openid-configuration":                                           public,
	"/api/mcp/.well-known/oauth-protected-resource":                               public,
	"/api/oauth/.well-known/oauth-authorization-server":                           public,
	"/api/oauth/.well-known/openid-configuration":                                 public,
	"/api/oauth/authorize":                                                        public, // validates and seals the request; stores nothing
	"/api/oauth/consent":                                                          read,   // shows an authorization request; the decision is a POST
	"/api/oauth/grants":                                                           read,
	"/api/custom_templates":                                                       read,
	"/api/custom_templates/{id}":                                                  read,
	"/api/custom_templates/{id}/file":                                             read,
	"/api/docker/{id}/containers":                                                 read,
	"/api/docker/{id}/containers/{containerId}/gpus":                              read,
	"/api/docker/{id}/dashboard":                                                  read,
	"/api/docker/{id}/images":                                                     read,
	"/api/edge_groups":                                                            read,
	"/api/edge_groups/{id}":                                                       read,
	"/api/edge_jobs":                                                              read,
	"/api/edge_jobs/{id}":                                                         read,
	"/api/edge_jobs/{id}/file":                                                    read,
	"/api/edge_jobs/{id}/tasks":                                                   read,
	"/api/edge_jobs/{id}/tasks/{taskID}/logs":                                     read,
	"/api/edge_stacks":                                                            read,
	"/api/edge_stacks/{id}":                                                       read,
	"/api/edge_stacks/{id}/file":                                                  read,
	"/api/endpoint_groups":                                                        read,
	"/api/endpoint_groups/{id}":                                                   read,
	"/api/endpoints":                                                              read, // records the heartbeat of the environments it lists: bookkeeping
	"/api/endpoints/agent_versions":                                               read,
	"/api/endpoints/summary":                                                      read,
	"/api/endpoints/{id}":                                                         read, // stores the one-time detection of metrics and storage support: bookkeeping
	"/api/endpoints/{id}/agent/docker":                                            proxied,
	"/api/endpoints/{id}/agent/host":                                              proxied, // forwarded to the agent as /host/...: host information
	"/api/endpoints/{id}/agent/kubernetes":                                        proxied,
	"/api/endpoints/{id}/azure":                                                   proxied,
	"/api/endpoints/{id}/docker":                                                  proxied,
	"/api/endpoints/{id}/dockerhub/{registryId}":                                  read, // asks Docker Hub for the pull limits with the stored credentials; returns the limits only
	"/api/endpoints/{id}/edge/stacks/{stackId}":                                   public,
	"/api/endpoints/{id}/edge/status":                                             public,
	"/api/endpoints/{id}/kubernetes":                                              proxied,
	"/api/endpoints/{id}/kubernetes/helm":                                         read,
	"/api/endpoints/{id}/kubernetes/helm/{release}":                               read,
	"/api/endpoints/{id}/kubernetes/helm/{release}/history":                       read,
	"/api/endpoints/{id}/registries":                                              read,
	"/api/endpoints/{id}/status":                                                  public,
	"/api/gitops/sources":                                                         read,
	"/api/gitops/sources/summary":                                                 read,
	"/api/gitops/sources/{id}":                                                    read,
	"/api/gitops/sources/{id}/workflows":                                          read,
	"/api/gitops/workflows":                                                       read,
	"/api/gitops/workflows/summary":                                               read,
	"/api/gitops/workflows/{id}":                                                  read,
	"/api/kubernetes/config":                                                      credential, // a kubeconfig whose token is accepted for every method
	"/api/stacks/{id}/webhook_secret":                                             credential, // signs calls to the webhook, which redeploy the stack
	"/api/kubernetes/{id}/applications":                                           read,
	"/api/kubernetes/{id}/applications/count":                                     read,
	"/api/kubernetes/{id}/cluster_role_bindings":                                  read,
	"/api/kubernetes/{id}/cluster_roles":                                          read,
	"/api/kubernetes/{id}/configmaps":                                             read,
	"/api/kubernetes/{id}/configmaps/count":                                       read,
	"/api/kubernetes/{id}/cron_jobs":                                              read,
	"/api/kubernetes/{id}/dashboard":                                              read,
	"/api/kubernetes/{id}/deployments":                                            read,
	"/api/kubernetes/{id}/describe":                                               read,
	"/api/kubernetes/{id}/events":                                                 read,
	"/api/kubernetes/{id}/ingressclasses":                                         read,
	"/api/kubernetes/{id}/ingresscontrollers":                                     writes, // reconciles and stores the allowed ingress classes
	"/api/kubernetes/{id}/ingresses":                                              read,
	"/api/kubernetes/{id}/ingresses/count":                                        read,
	"/api/kubernetes/{id}/jobs":                                                   read,
	"/api/kubernetes/{id}/max_resource_limits":                                    read,
	"/api/kubernetes/{id}/metrics/applications_resources":                         read,
	"/api/kubernetes/{id}/metrics/nodes":                                          read,
	"/api/kubernetes/{id}/metrics/nodes/{name}":                                   read,
	"/api/kubernetes/{id}/metrics/pods/namespace/{namespace}":                     read,
	"/api/kubernetes/{id}/metrics/pods/namespace/{namespace}/{name}":              read,
	"/api/kubernetes/{id}/namespaces":                                             read,
	"/api/kubernetes/{id}/namespaces/count":                                       read,
	"/api/kubernetes/{id}/namespaces/{namespace}":                                 read,
	"/api/kubernetes/{id}/namespaces/{namespace}/configmaps/{configmap}":          read,
	"/api/kubernetes/{id}/namespaces/{namespace}/deployments":                     read,
	"/api/kubernetes/{id}/namespaces/{namespace}/deployments/{name}":              read,
	"/api/kubernetes/{id}/namespaces/{namespace}/events":                          read,
	"/api/kubernetes/{id}/namespaces/{namespace}/ingresscontrollers":              writes, // reconciles and stores the allowed ingress classes
	"/api/kubernetes/{id}/namespaces/{namespace}/ingresses":                       read,
	"/api/kubernetes/{id}/namespaces/{namespace}/ingresses/{ingress}":             read,
	"/api/kubernetes/{id}/namespaces/{namespace}/persistent_volume_claims":        read,
	"/api/kubernetes/{id}/namespaces/{namespace}/persistent_volume_claims/{name}": read,
	"/api/kubernetes/{id}/namespaces/{namespace}/pods":                            read,
	"/api/kubernetes/{id}/namespaces/{namespace}/pods/{name}/log":                 read,
	"/api/kubernetes/{id}/namespaces/{namespace}/replicasets":                     read,
	"/api/kubernetes/{id}/namespaces/{namespace}/resource_quotas":                 read,
	"/api/kubernetes/{id}/namespaces/{namespace}/secrets/{secret}":                read,
	"/api/kubernetes/{id}/namespaces/{namespace}/service_accounts/{name}":         read,
	"/api/kubernetes/{id}/namespaces/{namespace}/services":                        read,
	"/api/kubernetes/{id}/namespaces/{namespace}/volumes":                         read,
	"/api/kubernetes/{id}/namespaces/{namespace}/volumes/{volume}":                read,
	"/api/kubernetes/{id}/nodes":                                                  read,
	"/api/kubernetes/{id}/nodes_limits":                                           read,
	"/api/kubernetes/{id}/persistent_volume_claims":                               read,
	"/api/kubernetes/{id}/persistent_volumes":                                     read,
	"/api/kubernetes/{id}/persistent_volumes/{name}":                              read,
	"/api/kubernetes/{id}/pods":                                                   read,
	"/api/kubernetes/{id}/rbac_enabled":                                           read,
	"/api/kubernetes/{id}/role_bindings":                                          read,
	"/api/kubernetes/{id}/roles":                                                  read,
	"/api/kubernetes/{id}/secrets":                                                read,
	"/api/kubernetes/{id}/secrets/count":                                          read,
	"/api/kubernetes/{id}/service_accounts":                                       read,
	"/api/kubernetes/{id}/services":                                               read,
	"/api/kubernetes/{id}/services/count":                                         read,
	"/api/kubernetes/{id}/storage_classes":                                        read,
	"/api/kubernetes/{id}/storage_classes/{name}":                                 read,
	"/api/kubernetes/{id}/version":                                                read,
	"/api/kubernetes/{id}/volumes":                                                read,
	"/api/kubernetes/{id}/volumes/count":                                          read,
	"/api/motd":                                                                   read, // fetches the message of the day
	"/api/registries":                                                             read,
	"/api/registries/proxies/gitlab":                                              relay, // sends the request to the host that a header names
	"/api/registries/{id}":                                                        read,
	"/api/roles":                                                                  read,
	"/api/backup/s3/settings":                                                     read, // says only whether the secrets are set
	"/api/backup/s3/status":                                                       read,
	"/api/settings":                                                               read,
	"/api/notifications/deliveries":                                               read,
	"/api/notifications/events":                                                   read,
	"/api/notifications/events/{id}":                                              read,
	"/api/notifications/settings":                                                 read,       // without the password and the secrets
	"/api/notifications/webhooks/{id}/events":                                     public,     // needs the secret of the webhook
	"/api/notifications/webhooks/{id}/events/{eventId}":                           public,     // needs the secret of the webhook
	"/api/notifications/webhooks/{id}/secret":                                     credential, // signs the calls, and reads the events
	"/api/settings/public":                                                        public,
	"/api/ssl":                                                                    read,
	"/api/stacks":                                                                 read,
	"/api/stacks/{id}":                                                            read,
	"/api/stacks/{id}/file":                                                       read,
	"/api/status":                                                                 public,
	"/api/system/info":                                                            read,
	"/api/system/nodes":                                                           read,
	"/api/system/status":                                                          public,
	"/api/system/version":                                                         read,
	"/api/tags":                                                                   read,
	"/api/team_memberships":                                                       read,
	"/api/teams":                                                                  read,
	"/api/teams/{id}":                                                             read,
	"/api/teams/{id}/memberships":                                                 read,
	"/api/templates":                                                              read, // fetches the template list
	"/api/templates/helm":                                                         read, // fetches the index of the repository that the query names
	"/api/templates/helm/{command:chart|values|readme}":                           read, // fetches a chart from the repository that the query names
	"/api/users":                        read,
	"/api/useractivity/authlogs":        read,
	"/api/useractivity/authlogs.csv":    read,
	"/api/useractivity/logs":            read,
	"/api/useractivity/logs.csv":        read,
	"/api/users/admin/check":            public,
	"/api/users/me":                     read,
	"/api/users/{id}":                   read,
	"/api/users/{id}/effective-access":  read,
	"/api/users/{id}/helm/repositories": read,
	"/api/users/{id}/memberships":       read,
	"/api/users/{id}/tokens":            read,
	"/api/webhooks":                     read,
	"/api/websocket/attach":             session,
	"/api/websocket/exec":               session,
	"/api/websocket/kubernetes-shell":   session,
	"/api/websocket/pod":                session,
}
