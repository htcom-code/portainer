/**
 * What the read-only role may do, of the authorizations that the UI asks for. Everything
 * else is hidden. The server decides what is allowed: this only hides what it would refuse.
 */
const readOnlyAuthorizations: ReadonlySet<string> = new Set([
  'DockerAgentBrowseList',
  'DockerContainerInspect',
  'DockerContainerLogs',
  'DockerContainerStats',
  'DockerServiceLogs',
  'DockerTaskInspect',
  'DockerTaskLogs',
  'K8sAccessSystemNamespaces',
  'K8sApplicationErrorDetailsR',
  'K8sClusterNodeR',
  'K8sConfigMapsR',
  'K8sCronJobsR',
  'K8sJobsR',
]);

export function isReadOnlyAuthorization(authorization: string) {
  return readOnlyAuthorizations.has(authorization);
}
