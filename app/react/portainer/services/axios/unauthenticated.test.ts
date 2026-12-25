import { beforeEach, describe, expect, it, vi } from 'vitest';

import { getReturnUrl } from '@/react/portainer/helpers/returnUrl';
import { suppressConsoleLogs } from '@/setup-tests/suppress-console';

import {
  leaveForLogin,
  rememberRoute,
  resetLeaving,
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

describe('leaveForLogin', () => {
  beforeEach(() => {
    localStorage.clear();
    resetLeaving();
    suppressConsoleLogs();
  });

  it('remembers the route, goes to the logout route and reloads, once', () => {
    window.location.hash = '#!/users';
    const reload = vi.fn();

    expect(leaveForLogin(reload)).toBe(true);
    expect(window.location.hash).toBe('#!/logout');
    expect(getReturnUrl()).toBe('#!/users');
    expect(reload).toHaveBeenCalledTimes(1);

    // further 401s of the same page change nothing, and above all do not remember the logout route
    expect(leaveForLogin(reload)).toBe(false);
    expect(getReturnUrl()).toBe('#!/users');
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('does nothing on a route that needs no session', () => {
    window.location.hash = '#!/auth';
    const reload = vi.fn();

    expect(leaveForLogin(reload)).toBe(false);
    expect(window.location.hash).toBe('#!/auth');
    expect(getReturnUrl()).toBeNull();
    expect(reload).not.toHaveBeenCalled();
  });
});
