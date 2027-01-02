import angular from 'angular';
import { dispatchCacheRefreshEvent } from '@/portainer/services/http-request.helper';
import { cleanReturnUrl } from '@/react/portainer/helpers/returnUrl';
import { getLoginMethod, getLoginOAuthProvider, LoginMethod } from '@/react/auth/loginMethod';
import { markLoggedOut } from '@/react/auth/autoLogin';

const INITIAL_ADMIN_ID = 1;

class LogoutController {
  /* @ngInject */
  constructor($async, $state, $transition$, $window, Authentication, StateManager, Notifications, LocalStorage, SettingsService) {
    this.$async = $async;
    this.$state = $state;
    this.$transition$ = $transition$;
    this.$window = $window;

    this.Authentication = Authentication;
    this.StateManager = StateManager;
    this.Notifications = Notifications;
    this.LocalStorage = LocalStorage;
    this.SettingsService = SettingsService;

    this.logo = this.StateManager.getState().application.logo;
    this.logoutAsync = this.logoutAsync.bind(this);

    this.onInit = this.onInit.bind(this);
  }

  /**
   * UTILS FUNCTIONS SECTION
   */
  async logoutAsync() {
    const { error, explicit } = this.$transition$.params();
    const settings = await this.publicSettings();
    const isPasswordSession = this.isPasswordSession();
    const oauthLogoutURI = this.oauthLogoutURI(settings);

    try {
      await this.Authentication.logout();
    } finally {
      // always clear the kubernetes cache
      dispatchCacheRefreshEvent();

      this.LocalStorage.storeLogoutReason(error);

      // Only a logout the user asked for ends the session at the provider. This route is also how the
      // application leaves when the session expired or was never there: calling the provider's logout
      // then would end the user's single sign-on session for a page that merely needed a login.
      if (explicit) {
        cleanReturnUrl();
        // the login screen that follows must not sign the user straight back in
        markLoggedOut();
      }

      if (explicit && oauthLogoutURI && !isPasswordSession) {
        this.$window.location.href = oauthLogoutURI;
      } else {
        this.$state.go('portainer.auth', { reload: true });
      }
    }
  }

  // The settings only name the logout URL of the provider. When the server refuses to give them (a gateway
  // that answers every request with 401, for instance), leaving must go on without them: stopping here
  // kept the user on "Logout in progress". The login screen that follows says what is wrong.
  async publicSettings() {
    try {
      return await this.SettingsService.publicSettings();
    } catch (err) {
      // eslint-disable-next-line no-console
      console.error('Unable to retrieve public settings during logout', err);
      return {};
    }
  }

  // The logout URL of the provider the user signed in with. A session that predates the provider list,
  // or whose provider was removed, falls back to the first provider.
  oauthLogoutURI(settings) {
    const providerId = getLoginOAuthProvider();
    const provider = (settings.OAuthProviders || []).find((p) => p.ID === providerId);

    return provider ? provider.LogoutURI : settings.OAuthLogoutURI;
  }

  isPasswordSession() {
    const loginMethod = getLoginMethod();
    if (loginMethod) {
      return loginMethod === LoginMethod.Password;
    }

    return this.Authentication.getUserDetails().ID === INITIAL_ADMIN_ID;
  }

  logout() {
    return this.$async(this.logoutAsync);
  }

  /**
   * END UTILS FUNCTIONS SECTION
   */

  async onInit() {
    try {
      await this.logout();
    } catch (err) {
      this.Notifications.error('Failure', err, 'An error occurred during logout');
    }
  }

  $onInit() {
    return this.$async(this.onInit);
  }

  /**
   * END ON INIT SECTION
   */
}

export default LogoutController;
angular.module('portainer.app').controller('LogoutController', LogoutController);
