import { hasAuthorizations } from './useUser';

describe('hasAuthorizations', () => {
  const user = { EndpointAuthorizations: {}, readOnlyEndpoints: [2] };

  it.each([
    ['standard user, write', 'DockerContainerStart', 1, true],
    ['no environment', 'DockerContainerStart', undefined, true],
    ['read-only user, write', 'DockerContainerStart', 2, false],
    ['read-only user, console', ['DockerExecStart'], 2, false],
    ['read-only user, export', 'DockerImageGet', 2, false],
    ['read-only user, logs', 'DockerContainerLogs', 2, true],
    ['one of them', ['DockerExecStart', 'DockerContainerLogs'], 2, true],
    ['nothing asked', [], 2, true],
  ])('%s', (_, authorizations, environmentId, expected) => {
    expect(hasAuthorizations(user, authorizations, environmentId)).toBe(
      expected
    );
  });
});
