import { beforeEach, describe, expect, it } from 'vitest';

import {
  OAuthProviderKind,
  PublicOAuthProvider,
} from '@/react/portainer/settings/types';

import {
  autoLoginProvider,
  isAutoLoginSkipped,
  markAutoLoginAttempted,
  markLoggedOut,
  resetAutoLogin,
  sessionDidNotHold,
} from './autoLogin';

const google: PublicOAuthProvider = {
  ID: 'google',
  Name: 'Google',
  Kind: OAuthProviderKind.Google,
  LoginURL: 'api/auth/oauth/login?provider=google',
  LogoutURI: '',
};

const gateway: PublicOAuthProvider = {
  ID: 'gateway',
  Name: 'Company SSO',
  Kind: OAuthProviderKind.Custom,
  LoginURL: 'api/auth/oauth/login?provider=gateway',
  LogoutURI: '',
  AutoLogin: true,
};

const providers = [google, gateway];

describe('autoLoginProvider', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  it('goes to the provider marked for automatic sign-in', () => {
    expect(autoLoginProvider({ oauthActive: true, providers })).toBe(gateway);
  });

  it('shows the login screen when no provider is marked', () => {
    expect(
      autoLoginProvider({ oauthActive: true, providers: [google] })
    ).toBeUndefined();
    expect(
      autoLoginProvider({ oauthActive: true, providers: [] })
    ).toBeUndefined();
  });

  it('does nothing when OAuth is not the authentication method', () => {
    expect(
      autoLoginProvider({ oauthActive: false, providers })
    ).toBeUndefined();
  });

  it('keeps the login screen reachable with auto_login=false in the address', () => {
    expect(
      autoLoginProvider({
        oauthActive: true,
        providers,
        search: '?auto_login=false',
      })
    ).toBeUndefined();
    expect(
      autoLoginProvider({
        oauthActive: true,
        providers,
        hash: '#!/auth?auto_login=false',
      })
    ).toBeUndefined();
  });

  it('does not send the user back in after a logout in the same tab', () => {
    markLoggedOut();

    expect(autoLoginProvider({ oauthActive: true, providers })).toBeUndefined();
  });

  it('tries once: a provider error or a refused account does not loop', () => {
    expect(autoLoginProvider({ oauthActive: true, providers })).toBe(gateway);
    markAutoLoginAttempted();

    // back on the login screen without a session
    expect(autoLoginProvider({ oauthActive: true, providers })).toBeUndefined();
    expect(autoLoginProvider({ oauthActive: true, providers })).toBeUndefined();
  });

  it('shows a message instead of leaving when there is one', () => {
    expect(
      autoLoginProvider({
        oauthActive: true,
        providers,
        reason: 'Unable to login via OAuth: Invalid OAuth state, try again',
      })
    ).toBeUndefined();
  });

  it('does not leave an address the provider does not come back to', () => {
    const viaGateway = {
      ...gateway,
      RedirectURI: 'https://gateway.example.com/portainer/',
    };

    // Portainer's own address, next to the gateway: the login could not complete here
    expect(
      autoLoginProvider({
        oauthActive: true,
        providers: [viaGateway],
        here: 'https://10.0.0.5:9443/',
      })
    ).toBeUndefined();

    expect(
      autoLoginProvider({
        oauthActive: true,
        providers: [viaGateway],
        here: 'https://gateway.example.com/portainer/',
      })
    ).toBe(viaGateway);
  });

  it('signs in automatically again once a session was opened by hand', () => {
    markLoggedOut();
    resetAutoLogin();

    expect(autoLoginProvider({ oauthActive: true, providers })).toBe(gateway);
  });

  it('signs in automatically again when a session opened automatically ends later (expiry)', () => {
    markAutoLoginAttempted();
    resetAutoLogin();

    const later = Date.now() + 10 * 60 * 1000;
    expect(sessionDidNotHold(later)).toBe(false);
    expect(
      autoLoginProvider({ oauthActive: true, providers, now: later })
    ).toBe(gateway);
  });

  it('stops when a session opened automatically is gone at once: its cookie is not coming back', () => {
    // automatic sign-in, success...
    markAutoLoginAttempted();
    resetAutoLogin();

    // ...and the login screen again a moment later, without a session
    expect(sessionDidNotHold()).toBe(true);
    expect(autoLoginProvider({ oauthActive: true, providers })).toBeUndefined();
  });
});

describe('isAutoLoginSkipped', () => {
  it.each([
    ['?auto_login=false', '', true],
    ['?auto_login=0', '', true],
    ['?auto_login=FALSE', '', true],
    ['?returnUrl=%2Fx&auto_login=no', '', true],
    ['', '#!/auth?auto_login=off', true],
    ['', '#!/auth', false],
    ['', '', false],
    ['?auto_login=true', '', false],
    ['?auto_login', '', false],
    ['?other=false', '#!/auth?reload=false', false],
    // a code or a state named after the parameter is not the parameter
    ['?state=auto_login%3Dfalse', '', false],
  ])('%s %s -> %s', (search, hash, expected) => {
    expect(isAutoLoginSkipped(search, hash)).toBe(expected);
  });
});
