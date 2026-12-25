angular.module('portainer.kubernetes').factory('KubernetesPortainerNamespaces', KubernetesPortainerNamespacesFactory);

function KubernetesPortainerNamespacesFactory($resource) {
  // relative, like every other API path: an absolute one leaves the sub-path Portainer may be served under
  const url = 'api/kubernetes/:endpointId/namespaces/:namespaceName/:action';
  return $resource(
    url,
    {},
    {
      toggleSystem: { method: 'PUT', params: { action: 'system' } },
    }
  );
}
