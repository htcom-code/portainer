import { beforeEach, describe, expect, it } from 'vitest';

import { getReturnUrl } from '@/react/portainer/helpers/returnUrl';

import {
  rememberRoute,
  routeOf,
  routeRequiresAuthentication,
} from './unauthenticated';

describe('routeRequiresAuthentication', () => {
  it.each([
    ['#!/auth', false],
    ['#!/auth?auto_login=false', false],
    ['#!/auth/', false],
    ['#!/logout', false],
    ['#/logout', false],
    ['#!/internal-auth', false],
    ['#!/init/admin', false],
    // The authentication settings are not the login screen: a 401 there is a lost session like any other.
    // Skipping it sent the user to the logout of the provider through the route guard.
    ['#!/settings/auth', true],
    ['#!/settings/authentication', true],
    ['#!/authz', true],
    ['#!/home', true],
    ['#!/docker/1/containers?filter=/auth', true],
    ['', true],
  ])('%s -> %s', (hash, expected) => {
    expect(routeRequiresAuthentication(hash)).toBe(expected);
  });

  it('reads the route out of the hash', () => {
    expect(routeOf('#!/settings/auth?x=1')).toBe('/settings/auth');
    expect(routeOf('#!/')).toBe('/');
    expect(routeOf('')).toBe('/');
  });
});

describe('rememberRoute', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('keeps the route to come back to after the login', () => {
    rememberRoute('#!/users');
    expect(getReturnUrl()).toBe('#!/users');

    rememberRoute('#!/docker/1/containers?state=running');
    expect(getReturnUrl()).toBe('#!/docker/1/containers?state=running');
  });

  it.each([
    '',
    '#!/auth',
    '#!/logout',
    '#/logout',
    '#!//evil.example.com/',
    'https://evil.example.com/#!/users',
    '#https://evil.example.com',
  ])(
    'keeps nothing for %j: only a route of the application is kept',
    (hash) => {
      rememberRoute(hash);

      expect(getReturnUrl()).toBeNull();
    }
  );
});
