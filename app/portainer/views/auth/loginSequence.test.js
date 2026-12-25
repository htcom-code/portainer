/**
 * The sequence a browser goes through when a page is opened without a session, played through the real
 * router: AngularJS and ui-router, the real route guard, the real 401 handling, the real return-URL
 * storage, the real login and logout controllers. Only the server, the services around it and the
 * reloading of the page are stand-ins.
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

// The controllers register themselves in this module when their file is loaded
angular.module('portainer.app', []);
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
    logins: 0,
    logouts: 0,
    settings: { AuthenticationMethod: authenticationMethod, OAuthProviders: providers, InternalAuthPolicy: 'everyone' },
    // the browser
    logoutReason: '',
    reloads: 0,
    leftFor: [], // addresses outside the application the browser was sent to
  };
}

/** Loads the application at the current address, as a browser does on a first visit or a reload */
function loadPage() {
  resetLeaving();

  const current = { alive: true, user: null, auth: null, injector: null, element: null };

  function reload() {
    world.reloads += 1;
    unloadPage(current);
  }

  const Authentication = {
    // what the real service does: with no user in memory, ask the server; the answer 401 goes through
    // the response interceptor, which is where the application decides to leave
    init: async () => {
      if (current.user) {
        return true;
      }
      await Promise.resolve();
      if (world.session) {
        current.user = { ID: 2 };
        return true;
      }
      leaveForLogin(reload);
      return false;
    },
    isAuthenticated: () => !!current.user,
    isAdmin: () => false,
    getUserDetails: () => current.user || {},
    login: async () => {
      world.logins += 1;
      world.session = true;
      current.user = { ID: 2 };
    },
    OAuthLogin: async () => {
      world.logins += 1;
      world.session = true;
      current.user = { ID: 2 };
    },
    logout: async () => {
      if (current.user) {
        world.logouts += 1;
        world.session = false;
      }
      current.user = null;
    },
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
    storeLogoutReason: (reason) => {
      world.logoutReason = reason || '';
    },
    getLogoutReason: () => world.logoutReason,
    cleanLogoutReason: () => {
      world.logoutReason = '';
    },
  };

  const StateManager = { initialize: async () => {}, getState: () => ({ application: { logo: 'logo' } }), clean: () => {} };
  const SettingsService = { publicSettings: async () => world.settings };
  const UserService = { administratorExists: async () => true };
  const Notifications = { error: vi.fn(), success: vi.fn() };
  const $async = (fn, ...args) => fn(...args);

  moduleCount += 1;
  const module = angular
    .module(`login-sequence-${moduleCount}`, [uiRouter])
    .factory('Authentication', () => Authentication)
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
            ($state) =>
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
            function controller($scope, $state, $stateParams, $urlService) {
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
            function controller($state, $transition$) {
              const logout = new LogoutController($async, $state, $transition$, $window, Authentication, StateManager, Notifications, LocalStorage, SettingsService);
              current.logoutDone = logout.onInit();
            },
          ],
        });
        $stateProvider.state({ name: 'portainer.home', url: '/home', template: '<div>home</div>' });
        $stateProvider.state({ name: 'portainer.users', url: '/users', template: '<div>users</div>' });
        $stateProvider.state({ name: 'portainer.account', url: '/account', template: '<div>account</div>' });
      },
    ])
    .run(['$transitions', ($transitions) => requiresAuthHook($transitions)]);

  current.element = document.createElement('div');
  current.element.innerHTML = '<div ui-view></div>';
  document.body.appendChild(current.element);
  current.injector = angular.bootstrap(current.element, [module.name]);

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

async function loginWithPassword() {
  page.auth.formValues = { Username: 'user', Password: 'password' };
  await page.auth.authenticateUserAsync();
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
    leaveForLogin(() => {
      world.reloads += 1;
      unloadPage();
    });
    await follow();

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
