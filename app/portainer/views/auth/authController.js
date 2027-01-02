import angular from 'angular';
import { getEnvironments } from '@/react/portainer/environments/environment.service';
import { dispatchCacheRefreshEvent } from '@/portainer/services/http-request.helper';
import { isSameDocumentUrl, isValidReturnUrl } from '@/portainer/helpers/url-utils';
import { storeReturnUrl, getReturnUrl, cleanReturnUrl } from '@/react/portainer/helpers/returnUrl';
import { setLoginOAuthProvider } from '@/react/auth/loginMethod';
import { autoLoginGaveUp, autoLoginProvider, automaticSessionWorked, markAutoLoginAttempted } from '@/react/auth/autoLogin';

const NO_RETURN_STATES = ['portainer.logout', 'portainer.auth', 'portainer.init'];

/**
 * The parts of a route as the router matches them: "/logs?page=2&tag=a&tag=b#top" gives the path
 * "/logs", the query as an object ({ page: '2', tag: ['a', 'b'] }) and the fragment "top".
 */
export function routeParts(route) {
  const fragmentAt = route.indexOf('#');
  const beforeFragment = fragmentAt === -1 ? route : route.slice(0, fragmentAt);
  const hash = fragmentAt === -1 ? '' : route.slice(fragmentAt + 1);

  const queryAt = beforeFragment.indexOf('?');
  const path = queryAt === -1 ? beforeFragment : beforeFragment.slice(0, queryAt);
  const query = queryAt === -1 ? '' : beforeFragment.slice(queryAt + 1);

  const search = {};
  new URLSearchParams(query).forEach((value, name) => {
    if (!Object.prototype.hasOwnProperty.call(search, name)) {
      search[name] = value;
    } else {
      search[name] = [].concat(search[name], value);
    }
  });

  return { path, search, hash };
}

// The services wrap the error of the request: { msg, err }
function isRefused(error) {
  const cause = error?.err || error;
  const status = cause?.status || cause?.response?.status;

  return status === 401 || status === 403;
}

class AuthenticationController {
  /* @ngInject */
  constructor(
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
    StatusService
  ) {
    this.$async = $async;
    this.$scope = $scope;
    this.$state = $state;
    this.$stateParams = $stateParams;
    this.$window = $window;
    this.$urlService = $urlService;
    this.Authentication = Authentication;
    this.UserService = UserService;
    this.StateManager = StateManager;
    this.Notifications = Notifications;
    this.SettingsService = SettingsService;
    this.URLHelper = URLHelper;
    this.LocalStorage = LocalStorage;
    this.StatusService = StatusService;

    this.logo = this.StateManager.getState().application.logo;
    this.formValues = {
      Username: '',
      Password: '',
    };
    this.state = {
      passwordInputType: 'password',
      showOAuthLogin: false,
      showStandardLogin: false,
      AuthenticationError: '',
      loginInProgress: true,
      OAuthProviders: [],
    };

    this.checkForEndpointsAsync = this.checkForEndpointsAsync.bind(this);
    this.postLoginSteps = this.postLoginSteps.bind(this);

    this.oAuthLoginAsync = this.oAuthLoginAsync.bind(this);
    this.internalLoginAsync = this.internalLoginAsync.bind(this);

    this.authenticateUserAsync = this.authenticateUserAsync.bind(this);

    this.manageOauthCodeReturn = this.manageOauthCodeReturn.bind(this);
    this.onSelectOAuthProvider = this.onSelectOAuthProvider.bind(this);
    this.authEnabledFlowAsync = this.authEnabledFlowAsync.bind(this);
    this.onInit = this.onInit.bind(this);
  }

  /**
   * UTILS FUNCTIONS SECTION
   */

  toggleShowPassword() {
    this.state.passwordInputType = this.state.passwordInputType === 'text' ? 'password' : 'text';
  }

  // set the password input type to password, so that browser autofills don't treat the input as text
  setPasswordInputType(inputType) {
    this.state.passwordInputType = inputType;
    document.getElementById('password').setAttribute('type', inputType);
  }

  logout(error) {
    this.Authentication.logout();
    this.state.loginInProgress = false;
    this.LocalStorage.storeLogoutReason(error);
    this.$window.location.reload();
  }

  error(err, message) {
    this.state.AuthenticationError = message;
    if (!err) {
      err = {};
    }
    this.Notifications.error('Failure', err, message);
    this.state.loginInProgress = false;
  }

  // Remembered only to pick the logout URL of the right provider; the server keeps the state of the login
  onSelectOAuthProvider(provider) {
    setLoginOAuthProvider(provider.ID);
  }

  // A same-document returnUrl is a ui-router route, not a page load: location.href would leave us on /auth with the spinner up.
  // Returns false when the route goes nowhere, so callers fall back to their normal destination.
  followReturnUrl(returnUrl) {
    if (!isSameDocumentUrl(returnUrl)) {
      this.$window.location.href = returnUrl;
      return true;
    }

    // The route is everything after "#!": a path, and possibly a query and a fragment of its own. The
    // router matches them as separate parts; given the whole as "path", an address with a query
    // matched no route at all and the login fell back to home.
    const route = new URL(returnUrl, this.$window.location.href).hash.replace(/^#!/, '');
    const { path, search, hash } = routeParts(route);
    const match = this.$urlService.match({ path, search, hash });
    if (match?.rule?.type !== 'STATE' || match.rule.state.name === this.$state.current.name) {
      return false;
    }

    // A login never leads to the logout, to a login screen or to the first set-up, whatever was stored
    // and however it was spelled: the router says which state the address is, and that is what is checked.
    if (NO_RETURN_STATES.some((name) => match.rule.state.name === name || match.rule.state.name.startsWith(`${name}.`))) {
      return false;
    }

    // The address is handed to the router as it was stored, so that a parameter arrives unchanged
    this.$urlService.url(route);
    this.$urlService.sync();
    return true;
  }

  /**
   * END UTILS FUNCTIONS SECTION
   */

  /**
   * POST LOGIN STEPS SECTION
   */

  async checkForEndpointsAsync() {
    try {
      const isAdmin = this.Authentication.isAdmin();
      const endpoints = await getEnvironments({ limit: 1, query: { excludeSnapshots: true } });

      if (this.Authentication.getUserDetails().forceChangePassword) {
        return this.$state.go('portainer.account');
      }

      if (endpoints.value.length === 0 && isAdmin) {
        return this.$state.go('portainer.wizard');
      }

      const returnUrl = getReturnUrl();
      cleanReturnUrl();
      if (returnUrl && isValidReturnUrl(returnUrl) && this.followReturnUrl(returnUrl)) {
        return;
      }

      return this.$state.go('portainer.home');
    } catch (err) {
      this.error(err, 'Unable to retrieve environments');
    }
  }

  async postLoginSteps() {
    await this.StateManager.initialize();

    await this.checkForEndpointsAsync();
  }
  /**
   * END POST LOGIN STEPS SECTION
   */

  /**
   * LOGIN METHODS SECTION
   */

  async oAuthLoginAsync(code, state) {
    try {
      await this.Authentication.OAuthLogin(code, state);
      this.URLHelper.cleanParameters();
    } catch (err) {
      // The code and the state are spent: leaving them in the address would replay them at the next reload.
      // Cleaning the address reloads the page, so the message is kept for the login screen that follows.
      const reason = err && err.data && err.data.message;
      this.LocalStorage.storeLogoutReason(reason ? `Unable to login via OAuth: ${reason}` : 'Unable to login via OAuth, try again.');
      this.URLHelper.cleanParameters();
    }
  }

  async internalLoginAsync(username, password) {
    await this.Authentication.login(username, password);
    await this.postLoginSteps();
  }

  /**
   * END LOGIN METHODS SECTION
   */

  /**
   * AUTHENTICATE USER SECTION
   */

  async authenticateUserAsync() {
    try {
      var username = this.formValues.Username;
      var password = this.formValues.Password;
      this.state.loginInProgress = true;
      await this.internalLoginAsync(username, password);
    } catch (err) {
      this.error(err, 'Unable to login');
    }
  }

  authenticateUser() {
    this.setPasswordInputType('password');
    return this.$async(this.authenticateUserAsync);
  }

  /**
   * END AUTHENTICATE USER SECTION
   */

  /**
   * ON INIT SECTION
   */
  // The state is not compared here: the server issued it and checks it, with the cookie of the browser that started the login
  async manageOauthCodeReturn(code, state) {
    await this.oAuthLoginAsync(code, state);
  }

  async authEnabledFlowAsync() {
    try {
      const exists = await this.UserService.administratorExists();
      if (!exists) {
        this.$state.go('portainer.init.admin');
      }
    } catch (err) {
      this.error(err, 'Unable to verify administrator account existence');
    }
  }

  toggleStandardLogin() {
    this.state.showStandardLogin = !this.state.showStandardLogin;
  }

  async onInit() {
    try {
      const settings = await this.SettingsService.publicSettings();
      this.state.OAuthProviders = settings.OAuthProviders || [];
      this.state.showOAuthLogin = settings.AuthenticationMethod === 3;
      // With the "everyone" policy the form sits next to the provider buttons; otherwise it stays behind
      // "Use internal authentication", which is how the initial administrator gets in
      this.state.showStandardLogin = !this.state.showOAuthLogin || settings.InternalAuthPolicy === 'everyone';

      const returnUrl = new URLSearchParams(this.$window.location.search).get('returnUrl');
      if (returnUrl && isValidReturnUrl(returnUrl)) {
        storeReturnUrl(returnUrl);
      }

      const code = this.URLHelper.getParameter('code');
      const state = this.URLHelper.getParameter('state');
      if (code && state) {
        await this.manageOauthCodeReturn(code, state);
        return;
      }

      // The provider came back with an error instead of a code (RFC 6749 4.1.2.1), e.g. the user refused
      if (state && this.URLHelper.getParameter('error')) {
        this.LocalStorage.storeLogoutReason('The OAuth provider did not authenticate you, try again.');
        this.URLHelper.cleanParameters();
        return;
      }
      if (!this.logo) {
        await this.StateManager.initialize();
        this.logo = this.StateManager.getState().application.logo;
      }
      if (this.$stateParams.logout || this.$stateParams.error) {
        this.logout(this.$stateParams.error);
        return;
      }
      const error = this.LocalStorage.getLogoutReason();
      if (error) {
        this.state.AuthenticationError = error;
        this.LocalStorage.cleanLogoutReason();
      }

      // always clear the kubernetes cache on login
      dispatchCacheRefreshEvent();

      if (this.Authentication.isAuthenticated()) {
        await this.postLoginSteps();
      }
      // Automatic sign-in: go to the provider marked for it, unless something says to show this screen
      // (see autoLogin.ts: the address asks for it, a logout, an earlier attempt, a message to show)
      const provider = autoLoginProvider({
        oauthActive: this.state.showOAuthLogin,
        providers: this.state.OAuthProviders,
        reason: error,
        search: this.$window.location.search,
        hash: this.$window.location.hash,
      });
      if (provider && !this.Authentication.isAuthenticated() && (await this.UserService.administratorExists())) {
        markAutoLoginAttempted();
        this.onSelectOAuthProvider(provider);
        // relative, like the buttons: it follows the base of the page under a sub-path
        this.$window.location.href = provider.LoginURL;
        return;
      }

      // Automatic sign-in is held back because the sessions it opens do not last: say why nothing happens
      const hasAutoLogin = this.state.OAuthProviders.some((p) => p.AutoLogin);
      if (!error && !this.Authentication.isAuthenticated() && this.state.showOAuthLogin && hasAutoLogin && autoLoginGaveUp()) {
        // A session that worked and ended is not a sign of a wrong public URL: the browser did send it back
        this.state.AuthenticationError = automaticSessionWorked()
          ? 'You were signed in automatically more than once, but each session ended soon after, so automatic sign-in has stopped in this tab. A gateway in front of Portainer may be refusing its requests. You can still sign in below.'
          : 'You were signed in automatically, but the session did not last, so automatic sign-in has stopped in this tab. If it happens to everyone, the public URL of Portainer may be wrong: an administrator can check it from the address of Portainer itself. You can still sign in below.';
      }

      this.state.loginInProgress = false;

      await this.authEnabledFlowAsync();
    } catch (err) {
      // Without the settings there is nothing to sign in with. Say so on the screen: the notification is
      // gone after a few seconds, and the spinner alone would look like a login that never ends.
      this.error(err, 'Unable to retrieve public settings');
      this.state.AuthenticationError = isRefused(err)
        ? 'The server refused the request. If you reach Portainer through a gateway, your session there may have ended. Reload the page to try again.'
        : 'Portainer did not answer as expected. Reload the page to try again.';
    }
  }

  $onInit() {
    return this.$async(this.onInit);
  }

  /**
   * END ON INIT SECTION
   */
}

export default AuthenticationController;
angular.module('portainer.app').controller('AuthenticationController', AuthenticationController);
