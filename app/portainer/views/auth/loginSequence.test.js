/**
 * The sequence a browser goes through when a page is opened without a session, played through the real
 * router: AngularJS and ui-router, the real route guard, the real 401 handling, the real return-URL
 * storage, the real Authentication service with the real emptying of the session storage, the real login
 * and logout controllers. Only the server, the other services and the reloading of the page are stand-ins.
 *
 * The unit tests of each of these pieces passed while their sequence signed every user out the moment
 * they signed in: on the page that lost its session, the 401 moved the address to the logout route
 * while the guard was still waiting to learn whether there was a session; the guard then stored the
 * address it found, the logout route, as the place to come back to, and the login followed it.
 */
import angular from 'angular';
import uiRouter from '@uirouter/angularjs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { requiresAuthHook } from '@/portainer/authorization-guard';
import { leaveForLogin, resetLeaving } from '@/react/portainer/services/axios/unauthenticated';
import { getReturnUrl } from '@/react/portainer/helpers/returnUrl';
import { suppressConsoleLogs } from '@/setup-tests/suppress-console';

vi.mock('@/react/portainer/environments/environment.service', () => ({
  getEnvironments: vi.fn(() => Promise.resolve({ value: [{ Id: 1 }] })),
}));

vi.mock('@/portainer/services/http-request.helper', () => ({
  dispatchCacheRefreshEvent: vi.fn(),
}));

// What the page asks the server through the modules mocked below
const server = vi.hoisted(() => ({ getCurrentUser: null }));

vi.mock('@/portainer/users/queries/useLoadCurrentUser', () => ({
  getCurrentUser: () => server.getCurrentUser(),
}));

// The controllers and the Authentication service register themselves in this module when their file is
// loaded; the service file uses the global angular, as the application does
globalThis.angular = angular;
angular.module('portainer.app', []);
await import('@/portainer/services/authentication.js');
const { default: AuthenticationController } = await import('./authController.js');
const { default: LogoutController } = await import('../logout/logoutController.js');

const PROVIDER = { ID: 'sso', Name: 'Company SSO', Kind: 'custom', LoginURL: 'api/auth/oauth/login?provider=sso', LogoutURI: 'https://sso.example.com/logout' };

/** What outlives a page: the server, and what the browser keeps besides local and session storage */
let world;
/** The page currently loaded */
let page;
let moduleCount = 0;

function newWorld({ authenticationMethod = 1, providers = [] } = {}) {
  return {
    // the server
    session: false,
    // a gateway serves the pages but answers every API call with 401
    refusing: false,
    logins: 0,
    logouts: 0,
    settings: { AuthenticationMethod: authenticationMethod, OAuthProviders: providers, InternalAuthPolicy: 'everyone' },
    // the browser
    logoutReason: '',
    userId: null,
    reloads: 0,
    leftFor: [], // addresses outside the application the browser was sent to
  };
}

/** Loads the application at the current address, as a browser does on a first visit or a reload */
function loadPage() {
  resetLeaving();

  const current = { alive: true, auth: null, injector: null, element: null };

  function reload() {
    world.reloads += 1;
    unloadPage(current);
  }

  // The server behind the real Authentication service
  server.getCurrentUser = async () => {
    await Promise.resolve();
    if (!world.session || world.refusing) {
      // answered 401: the response interceptor is where the application decides to leave
      leaveForLogin(reload);
      throw new Error('401');
    }
    return { Id: 2, Username: 'user', Role: 2 };
  };

  const resource = (action) => () => ({ $promise: Promise.resolve().then(action) });
  const Auth = {
    login: resource(() => {
      world.logins += 1;
      world.session = true;
    }),
    logout: resource(() => {
      world.logouts += 1;
      world.session = false;
    }),
  };
  const OAuth = {
    validate: resource(() => {
      world.logins += 1;
      world.session = true;
    }),
  };

  // window as the controllers see it: the real location, except that leaving the application is recorded
  const $window = {
    location: {
      get href() {
        return window.location.href;
      },
      set href(address) {
        world.leftFor.push(address);
      },
      get search() {
        return window.location.search;
      },
      get hash() {
        return window.location.hash;
      },
      get origin() {
        return window.location.origin;
      },
      get pathname() {
        return window.location.pathname;
      },
      reload,
    },
  };

  const URLHelper = {
    getParameter: (name) => new URLSearchParams(window.location.search).get(name) || undefined,
    // the real one replaces the address by the same without query, which loads the page again
    cleanParameters: () => {
      window.history.replaceState(null, '', window.location.pathname + window.location.hash);
      reload();
    },
  };

  const LocalStorage = {
    getUserId: () => world.userId,
    storeUserId: (id) => {
      world.userId = id;
    },
    cleanAuthData: () => {
      world.userId = null;
    },
    storeLogoutReason: (reason) => {
      world.logoutReason = reason || '';
    },
    getLogoutReason: () => world.logoutReason,
    cleanLogoutReason: () => {
      world.logoutReason = '';
    },
  };

  const StateManager = { initialize: async () => {}, getState: () => ({ application: { logo: 'logo' } }), clean: () => {} };
  const EndpointProvider = { clean: () => {}, currentEndpoint: () => undefined, endpointID: () => undefined };
  const ThemeManager = { autoTheme: () => {}, setTheme: () => {} };
  const SettingsService = {
    publicSettings: async () => {
      if (world.refusing) {
        throw { msg: 'Unable to retrieve application settings', err: { status: 401 } };
      }
      return world.settings;
    },
  };
  const UserService = { administratorExists: async () => true };
  const Notifications = { error: vi.fn(), success: vi.fn() };
  const $async = (fn, ...args) => fn(...args);

  moduleCount += 1;
  const module = angular
    .module(`login-sequence-${moduleCount}`, [uiRouter, 'portainer.app'])
    .factory('$async', () => $async)
    .factory('Auth', () => Auth)
    .factory('OAuth', () => OAuth)
    .factory('LocalStorage', () => LocalStorage)
    .factory('StateManager', () => StateManager)
    .factory('EndpointProvider', () => EndpointProvider)
    .factory('ThemeManager', () => ThemeManager)
    .config([
      '$stateProvider',
      '$locationProvider',
      '$urlRouterProvider',
      ($stateProvider, $locationProvider, $urlRouterProvider) => {
        // as in app/config.js
        $locationProvider.hashPrefix('!');
        $urlRouterProvider.otherwise('/auth');

        // as in app/portainer/__module.js: the states that matter here, with their access data
        $stateProvider.state({
          name: 'root',
          abstract: true,
          template: '<div ui-view></div>',
          onEnter: [
            '$state',
            'Authentication',
            ($state, Authentication) =>
              (async () => {
                const loggedIn = await Authentication.init();
                const next = $state.transition && $state.transition.to();
                const name = next ? next.name : '';
                if (!loggedIn && !['portainer.logout', 'portainer.auth'].some((route) => name.startsWith(route))) {
                  $state.go('portainer.logout');
                  throw new Error('Unauthenticated');
                }
              })(),
          ],
        });
        $stateProvider.state({ name: 'portainer', parent: 'root', abstract: true, template: '<div ui-view></div>', data: { access: 'restricted' } });
        $stateProvider.state({
          name: 'portainer.auth',
          url: '/auth',
          params: { reload: false },
          template: '<div>login</div>',
          data: { access: undefined },
          controller: [
            '$scope',
            '$state',
            '$stateParams',
            '$urlService',
            'Authentication',
            function controller($scope, $state, $stateParams, $urlService, Authentication) {
              current.auth = new AuthenticationController(
                $async,
                $scope,
                $state,
                $stateParams,
                $window,
                $urlService,
                Authentication,
                UserService,
                StateManager,
                Notifications,
                SettingsService,
                URLHelper,
                LocalStorage,
                {}
              );
              current.authReady = current.auth.onInit();
            },
          ],
        });
        $stateProvider.state({
          name: 'portainer.logout',
          url: '/logout',
          params: { error: '', explicit: false },
          template: '<div>logout</div>',
          data: { access: undefined },
          controller: [
            '$state',
            '$transition$',
            'Authentication',
            function controller($state, $transition$, Authentication) {
              const logout = new LogoutController($async, $state, $transition$, $window, Authentication, StateManager, Notifications, LocalStorage, SettingsService);
              current.logoutDone = logout.onInit();
            },
          ],
        });
        $stateProvider.state({ name: 'portainer.home', url: '/home', template: '<div>home</div>' });
        $stateProvider.state({ name: 'portainer.users', url: '/users', template: '<div>users</div>' });
        $stateProvider.state({ name: 'portainer.account', url: '/account', template: '<div>account</div>' });
        // routes with a query, as in app/portainer/__module.js and elsewhere in the application
        $stateProvider.state({ name: 'portainer.mcpOAuthConsent', url: '/mcp-oauth/consent?request', template: '<div>consent</div>' });
        $stateProvider.state({ name: 'portainer.logs', url: '/logs?page&filter', template: '<div>logs</div>' });
        // the first set-up
        $stateProvider.state({ name: 'portainer.init', abstract: true, url: '/init', template: '<div ui-view></div>', data: { access: undefined } });
        $stateProvider.state({ name: 'portainer.init.admin', url: '/admin', template: '<div>init</div>' });
        $stateProvider.state({ name: 'portainer.init.edge', url: '/edge', template: '<div>init</div>' });
      },
    ])
    .run(['$transitions', ($transitions) => requiresAuthHook($transitions)]);

  current.element = document.createElement('div');
  current.element.innerHTML = '<div ui-view></div>';
  document.body.appendChild(current.element);
  current.injector = angular.bootstrap(current.element, [module.name]);

  current.reload = reload;
  page = current;
  return current;
}

function unloadPage(current = page) {
  if (!current || !current.alive) {
    return;
  }
  current.alive = false;
  // a page that is gone no longer reacts to the address
  angular.element(window).off('hashchange popstate');
  current.injector.get('$rootScope').$destroy();
  current.element.remove();
}

/** Lets the page do what it has to do: transitions, promises, digests */
async function settle(current = page) {
  for (let i = 0; i < 40; i += 1) {
    await new Promise((resolve) => {
      setTimeout(resolve, 0);
    });
    if (current.alive) {
      current.injector.get('$rootScope').$digest();
    }
  }
}

/** Opens an address in the browser and plays every reload the application asks for */
async function open(address) {
  unloadPage();
  window.history.replaceState(null, '', address);

  let reloads;
  do {
    reloads = world.reloads;
    loadPage();
    await settle();
  } while (world.reloads !== reloads && world.reloads < 10);
}

/** Lets the current page finish, reloads included (after a login through the provider, for instance) */
async function follow() {
  await settle();
  while (!page.alive && world.reloads < 10) {
    loadPage();
    await settle();
  }
}

function currentState() {
  return page.injector.get('$state').current.name;
}

function currentParams() {
  return page.injector.get('$state').params;
}

async function loginWithPassword() {
  page.auth.formValues = { Username: 'user', Password: 'password' };
  await page.auth.authenticateUserAsync();
  await follow();
}

/** A request of the displayed page is answered 401: the session is gone */
async function loseSession() {
  world.session = false;
  leaveForLogin(page.reload);
  await follow();
}

/** The provider sends the browser back to the root of the application with a code and a state */
async function returnFromProvider() {
  await open('/?code=the-code&state=the-state');
}

let restoreConsole;

beforeEach(() => {
  restoreConsole = suppressConsoleLogs();
  localStorage.clear();
  window.sessionStorage.clear();
  window.history.replaceState(null, '', '/');
  world = newWorld();
});

afterEach(() => {
  unloadPage();
  restoreConsole();
});

describe('a page opened without a session', () => {
  it('shows the login screen, and the password login lands on the page that was asked for', async () => {
    await open('/#!/users');

    // the 401 made the application leave through the logout route, which reloaded the page
    expect(world.reloads).toBe(1);
    expect(currentState()).toBe('portainer.auth');
    expect(world.logouts).toBe(0);
    // what is remembered is the page that was asked for, not the logout route the address passed through
    expect(getReturnUrl()).toMatch(/#!\/users$/);
    expect(world.leftFor).toEqual([]);

    await loginWithPassword();

    expect(world.logins).toBe(1);
    expect(world.logouts).toBe(0);
    expect(world.session).toBe(true);
    expect(currentState()).toBe('portainer.users');
    expect(getReturnUrl()).toBeNull();
  });

  it.each(['/#!/logout', '#!/logout', '/?x=1#!/logout', '#!/auth'])('never follows %s, left in the storage of the browser by an earlier version', async (stored) => {
    await open('/');
    localStorage.setItem('portainer.RETURN_URL', JSON.stringify(stored));

    await loginWithPassword();

    expect(world.logouts).toBe(0);
    expect(world.session).toBe(true);
    expect(world.leftFor).toEqual([]);
    expect(currentState()).toBe('portainer.home');
  });

  it('lands on home after a plain visit to the root', async () => {
    await open('/');

    expect(world.reloads).toBe(0);
    expect(currentState()).toBe('portainer.auth');
    expect(getReturnUrl()).toBeNull();

    await loginWithPassword();

    expect(world.logouts).toBe(0);
    expect(currentState()).toBe('portainer.home');
  });

  it('lands on the page that was asked for after a login with a provider button', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [PROVIDER] });

    await open('/#!/users');
    expect(currentState()).toBe('portainer.auth');
    expect(page.auth.state.OAuthProviders).toEqual([PROVIDER]);
    // no automatic sign-in: the user clicks the button, goes to the provider and comes back
    expect(world.leftFor).toEqual([]);

    await returnFromProvider();

    expect(world.logins).toBe(1);
    expect(world.logouts).toBe(0);
    expect(world.session).toBe(true);
    expect(currentState()).toBe('portainer.users');
    // the provider's logout was never called
    expect(world.leftFor).toEqual([]);
  });

  it('signs in automatically once, and lands on the page that was asked for', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [{ ...PROVIDER, AutoLogin: true }] });

    await open('/#!/users');

    // straight to the provider, and only there
    expect(world.leftFor).toEqual(['api/auth/oauth/login?provider=sso']);
    expect(world.logouts).toBe(0);

    await returnFromProvider();

    expect(world.logins).toBe(1);
    expect(world.logouts).toBe(0);
    expect(currentState()).toBe('portainer.users');
    expect(world.leftFor).toEqual(['api/auth/oauth/login?provider=sso']);
  });

  it('signs in automatically after a plain visit to the root, and lands on home', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [{ ...PROVIDER, AutoLogin: true }] });

    await open('/');
    expect(world.leftFor).toEqual(['api/auth/oauth/login?provider=sso']);

    await returnFromProvider();

    expect(world.logins).toBe(1);
    expect(world.logouts).toBe(0);
    expect(currentState()).toBe('portainer.home');
  });
});

describe('a session that is lost while a page is displayed', () => {
  it('comes back to that page after the login, without calling the logout of the provider', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [PROVIDER] });
    world.session = true;

    await open('/#!/users');
    expect(currentState()).toBe('portainer.users');

    // the session expires on the server; the next request of the page is answered 401
    world.session = false;
    await loseSession();

    expect(currentState()).toBe('portainer.auth');
    expect(world.leftFor).toEqual([]);
    expect(getReturnUrl()).toBe('#!/users');

    await returnFromProvider();

    expect(currentState()).toBe('portainer.users');
    expect(world.leftFor).toEqual([]);
  });
});

describe('a logout the user asked for', () => {
  it('ends the session, forgets where to come back to, and the next login lands on home', async () => {
    world.session = true;
    await open('/#!/users');
    expect(currentState()).toBe('portainer.users');

    page.injector.get('$state').go('portainer.logout', { explicit: true });
    await follow();

    expect(world.logouts).toBe(1);
    expect(world.session).toBe(false);
    expect(currentState()).toBe('portainer.auth');
    expect(getReturnUrl()).toBeNull();

    await loginWithPassword();

    expect(world.logouts).toBe(1);
    expect(currentState()).toBe('portainer.home');
  });
});

describe('a request that is answered 401 every time', () => {
  // The session opens, a request of the page is refused, the application leaves through the logout route,
  // the login screen signs in automatically... In a browser this made 8 trips to the provider in 30
  // seconds and ended in the hour-long ban of the login rate limiter, which behind a gateway hits
  // everyone. What stops it is remembered in the session storage, which the logout route empties.
  it('does not send the browser round through the provider: one retry at most, then the login screen says why', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [{ ...PROVIDER, AutoLogin: true }] });

    await open('/#!/users');
    expect(world.leftFor).toHaveLength(1);

    let trips = 0;
    while (world.leftFor.length > trips && trips < 10) {
      trips = world.leftFor.length;
      await returnFromProvider();
      expect(world.session).toBe(true);
      await loseSession();
    }

    // the first automatic sign-in, and one more at most
    expect(world.leftFor.length).toBeLessThanOrEqual(2);
    expect(world.logins).toBeLessThanOrEqual(2);

    expect(currentState()).toBe('portainer.auth');
    expect(page.auth.state.loginInProgress).toBe(false);
    expect(page.auth.state.AuthenticationError).toMatch(/automatic sign-in has stopped/);
    // the provider's logout was never called, and the buttons are there to sign in by hand
    expect(world.leftFor.every((address) => address === PROVIDER.LoginURL)).toBe(true);
    expect(page.auth.state.OAuthProviders).toHaveLength(1);
  });

  it('empties the rest of the session storage when the session is lost', async () => {
    world.session = true;
    await open('/#!/users');
    window.sessionStorage.setItem('something.of.the.session', 'x');

    await loseSession();

    expect(window.sessionStorage.getItem('something.of.the.session')).toBeNull();
  });
});

describe('a 401 that does not come from Portainer', () => {
  // A gateway in front of Portainer answers 401 to the API calls of a page when its own session ended
  // (docs/gateway.md), while the session of Portainer may still be valid. Portainer cannot tell whose 401
  // it was, and leaves like for a lost session of its own. It must end on the page, not go round.
  it('ends on the page that was displayed: the Portainer session is renewed once', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [{ ...PROVIDER, AutoLogin: true }] });
    world.session = true;
    await open('/#!/users');
    expect(currentState()).toBe('portainer.users');

    // the gateway refuses one call; the reload that follows is where the user logs in at the gateway again
    leaveForLogin(page.reload);
    await follow();

    // the still valid Portainer session was ended on the way, and automatic sign-in opens a new one
    expect(world.logouts).toBe(1);
    expect(world.leftFor).toEqual([PROVIDER.LoginURL]);

    await returnFromProvider();

    expect(world.session).toBe(true);
    expect(world.logins).toBe(1);
    expect(currentState()).toBe('portainer.users');
    expect(world.leftFor).toHaveLength(1);
  });

  it('stops, like any persistent 401, when the gateway keeps refusing', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [{ ...PROVIDER, AutoLogin: true }] });
    world.session = true;
    await open('/#!/users');

    let rounds = 0;
    do {
      rounds += 1;
      leaveForLogin(page.reload);
      await follow();
      if (world.leftFor.length < rounds) {
        break;
      }
      await returnFromProvider();
    } while (rounds < 10);

    expect(world.leftFor.length).toBeLessThanOrEqual(2);
    expect(currentState()).toBe('portainer.auth');
    expect(page.auth.state.AuthenticationError).toMatch(/automatic sign-in has stopped/);
  });
});

describe('a gateway that answers every API call with 401', () => {
  it('ends on the login screen with a message, without a loop, and recovers with a reload', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [{ ...PROVIDER, AutoLogin: true }] });
    world.session = true;
    await open('/#!/users');

    world.refusing = true;
    leaveForLogin(page.reload);
    await follow();

    expect(currentState()).toBe('portainer.auth');
    expect(page.auth.state.loginInProgress).toBe(false);
    expect(page.auth.state.AuthenticationError).toMatch(/The server refused the request/);
    expect(world.leftFor).toEqual([]);
    expect(world.reloads).toBe(1);

    // a reload while it still refuses shows the same
    page.reload();
    await follow();
    expect(page.auth.state.AuthenticationError).toMatch(/The server refused the request/);

    // the gateway accepts requests again; the session of Portainer is still valid
    world.refusing = false;
    page.reload();
    await follow();

    expect(currentState()).toBe('portainer.users');
    expect(world.leftFor).toEqual([]);
  });
});

describe('a session that worked and is lost within a minute of an automatic sign-in', () => {
  it('is renewed once without a question, and the user returns to the page', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [{ ...PROVIDER, AutoLogin: true }] });
    await open('/#!/users');
    await returnFromProvider();
    expect(currentState()).toBe('portainer.users');

    await loseSession();
    expect(world.leftFor).toHaveLength(2);

    await returnFromProvider();
    expect(currentState()).toBe('portainer.users');
    expect(world.leftFor).toHaveLength(2);

    // lost as quickly again: it stops there, and does not blame the public URL
    await loseSession();
    expect(world.leftFor).toHaveLength(2);
    expect(currentState()).toBe('portainer.auth');
    expect(page.auth.state.AuthenticationError).toMatch(/each session ended soon after/);
    expect(page.auth.state.AuthenticationError).not.toMatch(/public URL/);
  });

  it('does not retry a session the browser never sent back', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [{ ...PROVIDER, AutoLogin: true }] });
    await open('/#!/users');

    // the login succeeds, but its cookie does not come back with the next request
    const { markAutoLoginAttempted, resetAutoLogin } = await import('@/react/auth/autoLogin');
    markAutoLoginAttempted();
    resetAutoLogin();
    await open('/#!/users');

    expect(world.leftFor).toHaveLength(1);
    expect(page.auth.state.AuthenticationError).toMatch(/the public URL of Portainer may be wrong/);
  });
});

describe('a logout the user asked for, right after an automatic sign-in', () => {
  // The login screen said "You were signed in automatically, but the session did not last" to a user who
  // had just chosen "Log out": the marker of the automatic sign-in was less than a minute old.
  async function signInAutomatically() {
    world = newWorld({ authenticationMethod: 3, providers: [{ ...PROVIDER, AutoLogin: true }] });
    await open('/');
    expect(world.leftFor).toHaveLength(1);
    await returnFromProvider();
    expect(currentState()).toBe('portainer.home');
  }

  async function logOutFromTheMenu() {
    page.injector.get('$state').go('portainer.logout', { explicit: true });
    await follow();
  }

  it('shows the login screen without a message, and does not sign in again', async () => {
    await signInAutomatically();

    await logOutFromTheMenu();

    // the provider's logout page was the next stop; the browser then comes back to the application
    expect(world.leftFor).toEqual([PROVIDER.LoginURL, PROVIDER.LogoutURI]);
    await open('/');

    expect(currentState()).toBe('portainer.auth');
    expect(page.auth.state.AuthenticationError).toBe('');
    expect(page.auth.state.loginInProgress).toBe(false);
    expect(world.leftFor).toHaveLength(2);
    expect(world.logins).toBe(1);
  });

  it('shows no message either after signing in again with the provider button and logging out', async () => {
    await signInAutomatically();
    await logOutFromTheMenu();
    await open('/');

    await returnFromProvider();
    expect(world.logins).toBe(2);
    await logOutFromTheMenu();
    await open('/');

    expect(currentState()).toBe('portainer.auth');
    expect(page.auth.state.AuthenticationError).toBe('');
  });
});

/**
 * A route with a query. The consent page of the MCP sign-in is one: the authorization endpoint sends the
 * browser to it with the sealed request in its address, and a visitor without session has to arrive
 * there after the login, with the request unchanged.
 */
describe('a page with a query opened without a session', () => {
  // as sealed by the server: URL-safe base64 without padding, several hundred characters, with - and _
  const sealed = `${'Ab-_09'.repeat(120)}-_z`;
  const consent = `/#!/mcp-oauth/consent?request=${sealed}`;

  function expectConsentPage() {
    expect(currentState()).toBe('portainer.mcpOAuthConsent');
    expect(currentParams().request).toBe(sealed);
    expect(currentParams().request).toHaveLength(723);
    expect(window.location.hash).toBe(`#!/mcp-oauth/consent?request=${sealed}`);
    expect(world.logouts).toBe(0);
    expect(getReturnUrl()).toBeNull();
  }

  it('arrives at the consent page after a password login, with the request unchanged', async () => {
    await open(consent);

    expect(currentState()).toBe('portainer.auth');
    expect(getReturnUrl()).toBe(consent);

    await loginWithPassword();

    expect(world.logins).toBe(1);
    expectConsentPage();
    expect(world.leftFor).toEqual([]);
  });

  it('arrives at the consent page after a login with a provider button', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [PROVIDER] });

    await open(consent);
    expect(currentState()).toBe('portainer.auth');
    expect(world.leftFor).toEqual([]);

    await returnFromProvider();

    expect(world.logins).toBe(1);
    expectConsentPage();
    expect(world.leftFor).toEqual([]);
  });

  it('arrives at the consent page after an automatic sign-in', async () => {
    world = newWorld({ authenticationMethod: 3, providers: [{ ...PROVIDER, AutoLogin: true }] });

    await open(consent);
    expect(world.leftFor).toEqual(['api/auth/oauth/login?provider=sso']);

    await returnFromProvider();

    expect(world.logins).toBe(1);
    expectConsentPage();
    expect(world.leftFor).toEqual(['api/auth/oauth/login?provider=sso']);
  });

  it('comes back to the consent page when the session is lost while it is displayed', async () => {
    world.session = true;

    await open(consent);
    expect(currentState()).toBe('portainer.mcpOAuthConsent');
    expect(currentParams().request).toBe(sealed);

    await loseSession();
    expect(currentState()).toBe('portainer.auth');

    await loginWithPassword();

    expectConsentPage();
  });

  it('opens the consent page directly with a session', async () => {
    world.session = true;

    await open(consent);

    expect(world.reloads).toBe(0);
    expect(currentState()).toBe('portainer.mcpOAuthConsent');
    expect(currentParams().request).toBe(sealed);
  });

  it('arrives at another route with its query parameters, encoded ones included', async () => {
    await open('/#!/logs?page=2&filter=a%20b%26c');

    expect(currentState()).toBe('portainer.auth');

    await loginWithPassword();

    expect(currentState()).toBe('portainer.logs');
    expect(currentParams().page).toBe('2');
    expect(currentParams().filter).toBe('a b&c');
    expect(world.logouts).toBe(0);
  });

  // A query used to make these fall back to home by accident: the address with its query matched no
  // route. Now that a query is understood, the route they name is what refuses them.
  it.each([
    '#!/logout?x=1',
    '/#!/logout?x=1',
    '/?y=2#!/logout?x=1',
    '#!/logout/?x=1',
    '#/logout?x=1',
    '#!/logout?returnUrl=%23!%2Fusers',
    '#!/logout?request=abc',
    '#!/%6Cogout?x=1',
    '#!/LOGOUT?x=1',
    '#!/auth?x=1',
    '#!/auth?reload=true',
    '#!/%61uth?x=1',
    '#!/init/admin?x=1',
    '#!/init/admin/?x=1',
    '#!/internal-auth?x=1',
    // not on the list of routes without session (app/react/auth/publicRoutes.ts), so the stored value
    // is accepted as such: here it is the state the router finds for the address that refuses it
    '#!/init/edge',
    '#!/init/edge?x=1',
    '#!/init/edge?x=1#top',
  ])('never follows %s', async (stored) => {
    await open('/');
    localStorage.setItem('portainer.RETURN_URL', JSON.stringify(stored));

    await loginWithPassword();

    expect(world.logouts).toBe(0);
    expect(world.session).toBe(true);
    expect(world.leftFor).toEqual([]);
    expect(currentState()).toBe('portainer.home');
  });

  it.each(['/?returnUrl=%23!%2Flogout%3Fx%3D1', '/?returnUrl=%23!%2Fauth%3Fx%3D1', '/?returnUrl=%23!%2Finit%2Fadmin%3Fx%3D1'])(
    'refuses %s in the address of the login page',
    async (address) => {
      await open(address);

      await loginWithPassword();

      expect(world.logouts).toBe(0);
      expect(world.session).toBe(true);
      expect(currentState()).toBe('portainer.home');
    }
  );

  it('follows a returnUrl with a query given in the address of the login page', async () => {
    await open(`/?returnUrl=${encodeURIComponent(`#!/mcp-oauth/consent?request=${sealed}`)}`);

    await loginWithPassword();

    expect(currentState()).toBe('portainer.mcpOAuthConsent');
    expect(currentParams().request).toBe(sealed);
  });
});
