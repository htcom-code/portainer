import { describe, expect, it } from 'vitest';

import { isPublicRoute, routeOf } from './publicRoutes';

describe('routeOf', () => {
  it.each([
    ['#!/users', '/users'],
    ['/#!/users', '/users'],
    ['/portainer/#!/users', '/users'],
    ['/portainer/?auto_login=false#!/users?page=2', '/users'],
    ['https://gateway.example.com/portainer/#!/users/', '/users'],
    ['#/users', '/users'],
    ['#!/settings/auth?x=1', '/settings/auth'],
    ['#!/', '/'],
    ['#!', '/'],
    ['#', '/'],
  ])('%s -> %s', (address, route) => {
    expect(routeOf(address)).toBe(route);
  });

  it('is undefined for an address without route', () => {
    expect(routeOf('/addons/portainer-run/services')).toBeUndefined();
    expect(routeOf('')).toBeUndefined();
  });
});

describe('isPublicRoute', () => {
  // every spelling of the routes that need no session
  it.each([
    '#!/logout',
    '/#!/logout',
    '#/logout',
    '/portainer/#!/logout',
    '/portainer/?returnUrl=x#!/logout',
    'https://gateway.example.com/portainer/#!/logout',
    '#!/logout?error=expired',
    '#!/logout/',
    '#!/auth',
    '/#!/auth?auto_login=false',
    '#!/internal-auth',
    '#!/init/admin',
  ])('%s is public', (address) => {
    expect(isPublicRoute(address)).toBe(true);
  });

  it.each([
    '#!/users',
    '#!/home',
    // the authentication settings are not the login screen
    '#!/settings/auth',
    '#!/authz',
    '#!/docker/1/containers?filter=/logout',
    '#!/',
    '/portainer/',
    '',
  ])('%s is not', (address) => {
    expect(isPublicRoute(address)).toBe(false);
  });
});
