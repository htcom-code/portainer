import { vi } from 'vitest';

import { clearLoginMethod, LoginMethod, setLoginMethod, setLoginOAuthProvider } from '@/react/auth/loginMethod';

import { suppressConsoleLogs } from '@/setup-tests/suppress-console';

import LogoutController from './logoutController';

vi.mock('angular', () => ({
  default: { module: () => ({ controller: vi.fn() }) },
}));

const OAUTH_LOGOUT_URI = 'https://idp.example.com/logout';

function buildController({ userId, loginMethod, oauthLogoutUri = OAUTH_LOGOUT_URI, oauthProviders, transitionParams = { explicit: true } }) {
  if (loginMethod) {
    setLoginMethod(loginMethod);
  }

  let user = userId === undefined ? {} : { ID: userId };
  const $state = { go: vi.fn() };
  const $window = { location: { href: '' } };
  const Authentication = {
    getUserDetails: () => user,
    logout: vi.fn(async () => {
      user = {};
      clearLoginMethod();
    }),
  };

  const controller = new LogoutController(
    vi.fn(),
    $state,
    { params: () => transitionParams },
    $window,
    Authentication,
    { getState: () => ({ application: { logo: '' } }) },
    { error: vi.fn() },
    { storeLogoutReason: vi.fn() },
    { publicSettings: async () => ({ OAuthLogoutURI: oauthLogoutUri, OAuthProviders: oauthProviders }) }
  );

  return { controller, $state, $window };
}

describe('LogoutController', () => {
  beforeEach(() => {
    localStorage.clear();
    window.sessionStorage.clear();
  });

  it('should send a password session to the login page when an OAuth logout URL is set', async () => {
    const { controller, $state, $window } = buildController({ userId: 1, loginMethod: LoginMethod.Password });

    await controller.logoutAsync();

    expect($state.go).toHaveBeenCalledWith('portainer.auth', { reload: true });
    expect($window.location.href).toBe('');
  });

  it('should send a password session to the login page when the session expired', async () => {
    const { controller, $state, $window } = buildController({
      userId: 1,
      loginMethod: LoginMethod.Password,
      transitionParams: { error: 'Session expired' },
    });

    await controller.logoutAsync();

    expect($state.go).toHaveBeenCalledWith('portainer.auth', { reload: true });
    expect($window.location.href).toBe('');
  });

  it('should send a password session with no loaded user details to the login page', async () => {
    const { controller, $state, $window } = buildController({ loginMethod: LoginMethod.Password });

    await controller.logoutAsync();

    expect($state.go).toHaveBeenCalledWith('portainer.auth', { reload: true });
    expect($window.location.href).toBe('');
  });

  it('should send an OAuth session of the initial admin to the OAuth logout URL', async () => {
    const { controller, $state, $window } = buildController({ userId: 1, loginMethod: LoginMethod.OAuth });

    await controller.logoutAsync();

    expect($window.location.href).toBe(OAUTH_LOGOUT_URI);
    expect($state.go).not.toHaveBeenCalled();
  });

  it('should send an OAuth user to the OAuth logout URL', async () => {
    const { controller, $state, $window } = buildController({ userId: 2, loginMethod: LoginMethod.OAuth });

    await controller.logoutAsync();

    expect($window.location.href).toBe(OAUTH_LOGOUT_URI);
    expect($state.go).not.toHaveBeenCalled();
  });

  it('should send any session to the login page when no OAuth logout URL is set', async () => {
    const { controller, $state, $window } = buildController({
      userId: 2,
      loginMethod: LoginMethod.OAuth,
      oauthLogoutUri: '',
    });

    await controller.logoutAsync();

    expect($state.go).toHaveBeenCalledWith('portainer.auth', { reload: true });
    expect($window.location.href).toBe('');
  });

  describe('when the session was lost or missing (the route is entered without the user asking to log out)', () => {
    it('should not call the logout of the provider: that would end the single sign-on session', async () => {
      const { controller, $state, $window } = buildController({ userId: 2, loginMethod: LoginMethod.OAuth, transitionParams: {} });

      await controller.logoutAsync();

      expect($window.location.href).toBe('');
      expect($state.go).toHaveBeenCalledWith('portainer.auth', { reload: true });
    });

    it('should let the login screen sign in automatically, and keep the page to come back to', async () => {
      const { controller } = buildController({ userId: 2, loginMethod: LoginMethod.OAuth, transitionParams: { error: '' } });
      localStorage.setItem('portainer.RETURN_URL', JSON.stringify('#!/users'));

      await controller.logoutAsync();

      expect(window.sessionStorage.getItem('portainer.OAUTH_AUTO_LOGIN_LOGGED_OUT')).toBeNull();
      expect(localStorage.getItem('portainer.RETURN_URL')).toBe(JSON.stringify('#!/users'));
    });
  });

  it('should go on to the login page when the server refuses to give the settings', async () => {
    const { controller, $state, $window } = buildController({ userId: 2, loginMethod: LoginMethod.OAuth, transitionParams: {} });
    controller.SettingsService.publicSettings = vi.fn().mockRejectedValue({ msg: 'refused', err: { status: 401 } });
    const restoreConsole = suppressConsoleLogs();

    await controller.logoutAsync();
    restoreConsole();

    expect($state.go).toHaveBeenCalledWith('portainer.auth', { reload: true });
    expect($window.location.href).toBe('');
  });

  it('should keep the user out after a logout they asked for', async () => {
    const { controller } = buildController({ userId: 2, loginMethod: LoginMethod.OAuth });
    localStorage.setItem('portainer.RETURN_URL', JSON.stringify('#!/users'));

    await controller.logoutAsync();

    expect(window.sessionStorage.getItem('portainer.OAUTH_AUTO_LOGIN_LOGGED_OUT')).not.toBeNull();
    expect(localStorage.getItem('portainer.RETURN_URL')).toBeNull();
  });

  describe('with several OAuth providers', () => {
    const oauthProviders = [
      { ID: 'google', LogoutURI: '' },
      { ID: 'github', LogoutURI: 'https://github.example.com/logout' },
    ];

    it('should send the user to the logout URL of the provider they signed in with', async () => {
      setLoginOAuthProvider('github');
      const { controller, $window } = buildController({ userId: 2, loginMethod: LoginMethod.OAuth, oauthProviders });

      await controller.logoutAsync();

      expect($window.location.href).toBe('https://github.example.com/logout');
    });

    it('should send the user to the login page when their provider has no logout URL', async () => {
      setLoginOAuthProvider('google');
      const { controller, $state, $window } = buildController({ userId: 2, loginMethod: LoginMethod.OAuth, oauthProviders });

      await controller.logoutAsync();

      expect($state.go).toHaveBeenCalledWith('portainer.auth', { reload: true });
      expect($window.location.href).toBe('');
    });

    it('should fall back to the first provider when the provider of the session is unknown', async () => {
      setLoginOAuthProvider('removed');
      const { controller, $window } = buildController({ userId: 2, loginMethod: LoginMethod.OAuth, oauthProviders });

      await controller.logoutAsync();

      expect($window.location.href).toBe(OAUTH_LOGOUT_URI);
    });
  });

  describe('when no login method was stored', () => {
    it('should send the initial admin to the login page', async () => {
      const { controller, $state, $window } = buildController({ userId: 1 });

      await controller.logoutAsync();

      expect($state.go).toHaveBeenCalledWith('portainer.auth', { reload: true });
      expect($window.location.href).toBe('');
    });

    it('should send any other user to the OAuth logout URL', async () => {
      const { controller, $window } = buildController({ userId: 2 });

      await controller.logoutAsync();

      expect($window.location.href).toBe(OAUTH_LOGOUT_URI);
    });
  });
});
