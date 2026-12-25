import { describe, it, expect, vi, beforeEach } from 'vitest';

import { getReturnUrl } from '@/react/portainer/helpers/returnUrl';

import AuthenticationController from './authController.js';

const AUTH_URL = 'http://localhost:9000/#!/auth';

vi.mock('angular', () => {
  const module = { controller: vi.fn() };
  return { default: { module: vi.fn(() => module) }, module: vi.fn(() => module) };
});

vi.mock('@/react/portainer/helpers/returnUrl', () => ({
  getReturnUrl: vi.fn(),
  cleanReturnUrl: vi.fn(),
  storeReturnUrl: vi.fn(),
}));

vi.mock('@/react/portainer/environments/environment.service', () => ({
  getEnvironments: vi.fn(() => Promise.resolve({ value: [{ Id: 1 }] })),
}));

vi.mock('@/portainer/services/http-request.helper', () => ({
  dispatchCacheRefreshEvent: vi.fn(),
}));

function buildController({ userDetails = {}, isAdmin = false, routes = {} } = {}) {
  const $state = { go: vi.fn(), current: { name: 'portainer.auth' } };
  const $window = { location: { href: AUTH_URL } };
  // stands in for ui-router: unknown paths fall to the `otherwise` rule (type RAW)
  const $urlService = {
    match: ({ path }) => (routes[path] ? { rule: { type: 'STATE', state: { name: routes[path] } } } : { rule: { type: 'RAW' } }),
    url: vi.fn(),
    sync: vi.fn(),
  };

  const controller = new AuthenticationController(
    vi.fn(),
    {},
    $state,
    {},
    $window,
    $urlService,
    {
      getUserDetails: () => ({ ID: 7, ...userDetails }),
      isAdmin: () => isAdmin,
    },
    {},
    { initialize: vi.fn(), getState: () => ({ application: { logo: '' } }) },
    { error: vi.fn() },
    {},
    {},
    {},
    {}
  );

  return { controller, $state, $window, $urlService };
}

beforeEach(() => {
  vi.clearAllMocks();
  getReturnUrl.mockReturnValue(null);
});

describe('postLoginSteps', () => {
  it('goes home when there is no returnUrl', async () => {
    const { controller, $state, $window } = buildController();

    await controller.postLoginSteps();

    expect($state.go).toHaveBeenCalledWith('portainer.home');
    expect($window.location.href).toBe(AUTH_URL);
  });

  it('follows a cross-document returnUrl', async () => {
    getReturnUrl.mockReturnValue('/addons/portainer-run/services');
    const { controller, $state, $window } = buildController();

    await controller.postLoginSteps();

    expect($window.location.href).toBe('/addons/portainer-run/services');
    expect($state.go).not.toHaveBeenCalled();
  });

  it('ignores an off-origin returnUrl', async () => {
    getReturnUrl.mockReturnValue('https://evil.example.com/steal');
    const { controller, $state, $window } = buildController();

    await controller.postLoginSteps();

    expect($state.go).toHaveBeenCalledWith('portainer.home');
    expect($window.location.href).toBe(AUTH_URL);
  });

  it('ignores a returnUrl that points at the API', async () => {
    getReturnUrl.mockReturnValue('/api/endpoints/1/kubernetes/api/v1/namespaces/default/services/http:web:80/proxy/');
    const { controller, $state, $window } = buildController();

    await controller.postLoginSteps();

    expect($state.go).toHaveBeenCalledWith('portainer.home');
    expect($window.location.href).toBe(AUTH_URL);
  });

  it('routes a same-document returnUrl through ui-router instead of location.href', async () => {
    getReturnUrl.mockReturnValue('#!/docker/dashboard');
    const { controller, $state, $window, $urlService } = buildController({
      routes: { '/docker/dashboard': 'docker.dashboard' },
    });

    await controller.postLoginSteps();

    expect($urlService.url).toHaveBeenCalledWith('/docker/dashboard');
    expect($urlService.sync).toHaveBeenCalled();
    expect($window.location.href).toBe(AUTH_URL);
    expect($state.go).not.toHaveBeenCalled();
  });

  it('falls back to the normal destination when the returnUrl matches no state', async () => {
    getReturnUrl.mockReturnValue('#!/does-not-exist');
    const { controller, $state, $window, $urlService } = buildController();

    await controller.postLoginSteps();

    expect($state.go).toHaveBeenCalledWith('portainer.home');
    expect($urlService.url).not.toHaveBeenCalled();
    expect($window.location.href).toBe(AUTH_URL);
  });

  it('falls back to the normal destination for a self-referential returnUrl', async () => {
    getReturnUrl.mockReturnValue('#!/auth');
    const { controller, $state, $urlService } = buildController({ routes: { '/auth': 'portainer.auth' } });

    await controller.postLoginSteps();

    expect($state.go).toHaveBeenCalledWith('portainer.home');
    expect($urlService.url).not.toHaveBeenCalled();
  });

  it('does not follow a returnUrl over a forced password change', async () => {
    getReturnUrl.mockReturnValue('/addons/portainer-run/services');
    const { controller, $state, $window } = buildController({ userDetails: { forceChangePassword: true } });

    await controller.postLoginSteps();

    expect($state.go).toHaveBeenCalledWith('portainer.account');
    expect($window.location.href).toBe(AUTH_URL);
  });

  it('does not follow a returnUrl over the wizard when an admin has no environments', async () => {
    const { getEnvironments } = await import('@/react/portainer/environments/environment.service');
    getEnvironments.mockResolvedValueOnce({ value: [] });
    getReturnUrl.mockReturnValue('/addons/portainer-run/services');
    const { controller, $state, $window } = buildController({ isAdmin: true });

    await controller.postLoginSteps();

    expect($state.go).toHaveBeenCalledWith('portainer.wizard');
    expect($window.location.href).toBe(AUTH_URL);
  });
});

describe('onInit', () => {
  function buildLoginController({ settings, parameters = {} }) {
    const Authentication = { OAuthLogin: vi.fn(async () => {}), isAuthenticated: () => false, logout: vi.fn() };
    const URLHelper = { getParameter: (name) => parameters[name], cleanParameters: vi.fn() };
    const LocalStorage = { getLogoutReason: () => '', cleanLogoutReason: vi.fn(), storeLogoutReason: vi.fn() };

    const controller = new AuthenticationController(
      vi.fn(),
      {},
      { go: vi.fn(), current: { name: 'portainer.auth' } },
      {},
      { location: { href: AUTH_URL, search: '' } },
      {},
      Authentication,
      { administratorExists: async () => true },
      { initialize: vi.fn(), getState: () => ({ application: { logo: 'logo' } }) },
      { error: vi.fn() },
      { publicSettings: async () => settings },
      URLHelper,
      LocalStorage,
      {}
    );

    return { controller, Authentication, URLHelper, LocalStorage };
  }

  const providers = [
    { ID: 'google', Name: 'Google', Kind: 'google', LoginURL: 'api/auth/oauth/login?provider=google' },
    { ID: 'github', Name: 'GitHub', Kind: 'github', LoginURL: 'api/auth/oauth/login?provider=github' },
  ];

  it('offers the providers of the public settings next to the form when everyone may use a password', async () => {
    const { controller } = buildLoginController({
      settings: { AuthenticationMethod: 3, OAuthProviders: providers, InternalAuthPolicy: 'everyone' },
    });

    await controller.onInit();

    expect(controller.state.OAuthProviders).toEqual(providers);
    expect(controller.state.showOAuthLogin).toBe(true);
    expect(controller.state.showStandardLogin).toBe(true);
  });

  it.each(['admins', 'nobody', undefined])('keeps the form behind "Use internal authentication" with the %s policy', async (policy) => {
    const { controller } = buildLoginController({
      settings: { AuthenticationMethod: 3, OAuthProviders: providers, InternalAuthPolicy: policy },
    });

    await controller.onInit();

    expect(controller.state.showOAuthLogin).toBe(true);
    expect(controller.state.showStandardLogin).toBe(false);

    // the way in of the initial administrator
    controller.toggleStandardLogin();
    expect(controller.state.showStandardLogin).toBe(true);
  });

  it('shows only the form with internal authentication', async () => {
    const { controller } = buildLoginController({ settings: { AuthenticationMethod: 1, OAuthProviders: [] } });

    await controller.onInit();

    expect(controller.state.showOAuthLogin).toBe(false);
    expect(controller.state.showStandardLogin).toBe(true);
  });

  it('hands the code and the state of the callback to the server, which is the one that checks the state', async () => {
    const { controller, Authentication, URLHelper } = buildLoginController({
      settings: { AuthenticationMethod: 3, OAuthProviders: providers },
      parameters: { code: 'the-code', state: 'the-state' },
    });

    await controller.onInit();

    expect(Authentication.OAuthLogin).toHaveBeenCalledWith('the-code', 'the-state');
    expect(URLHelper.cleanParameters).toHaveBeenCalled();
  });

  it('removes the spent code and state from the address when the server refuses the login, and keeps its reason', async () => {
    const { controller, Authentication, URLHelper, LocalStorage } = buildLoginController({
      settings: { AuthenticationMethod: 3, OAuthProviders: providers },
      parameters: { code: 'the-code', state: 'the-state' },
    });
    Authentication.OAuthLogin.mockRejectedValueOnce({ data: { message: 'Invalid OAuth state, try again' } });

    await controller.onInit();

    expect(URLHelper.cleanParameters).toHaveBeenCalledTimes(1);
    expect(LocalStorage.storeLogoutReason).toHaveBeenCalledWith('Unable to login via OAuth: Invalid OAuth state, try again');
  });

  it('does not call the server when the provider came back with an error', async () => {
    const { controller, Authentication, URLHelper, LocalStorage } = buildLoginController({
      settings: { AuthenticationMethod: 3, OAuthProviders: providers },
      parameters: { error: 'access_denied', state: 'the-state' },
    });

    await controller.onInit();

    expect(Authentication.OAuthLogin).not.toHaveBeenCalled();
    expect(LocalStorage.storeLogoutReason).toHaveBeenCalled();
    expect(URLHelper.cleanParameters).toHaveBeenCalled();
  });
});
