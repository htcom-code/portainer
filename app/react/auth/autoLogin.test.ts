import { beforeEach, describe, expect, it } from 'vitest';

import {
  OAuthProviderKind,
  PublicOAuthProvider,
} from '@/react/portainer/settings/types';

import {
  AUTO_LOGIN_WINDOW_MS,
  autoLoginGaveUp,
  autoLoginProvider,
  automaticSessionWorked,
  keepAutoLoginMarkers,
  MAX_AUTO_LOGINS,
  tooManyAutoLogins,
  isAutoLoginSkipped,
  markAutoLoginAttempted,
  markLoggedOut,
  markSessionWorked,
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

describe('a session opened automatically that worked and is lost at once', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  function signInAutomatically() {
    markAutoLoginAttempted();
    resetAutoLogin();
  }

  it('is renewed once, then automatic sign-in stops', () => {
    signInAutomatically();
    markSessionWorked();

    expect(autoLoginGaveUp()).toBe(false);
    expect(autoLoginProvider({ oauthActive: true, providers })).toBe(gateway);

    signInAutomatically();
    markSessionWorked();

    expect(autoLoginGaveUp()).toBe(true);
    expect(autoLoginProvider({ oauthActive: true, providers })).toBeUndefined();
  });

  it('is not renewed when the retry opens a session that does not work', () => {
    signInAutomatically();
    markSessionWorked();
    signInAutomatically();

    expect(automaticSessionWorked()).toBe(false);
    expect(autoLoginProvider({ oauthActive: true, providers })).toBeUndefined();
  });

  it('keeps what it knows when the session storage is emptied', () => {
    signInAutomatically();
    markSessionWorked();
    keepAutoLoginMarkers(() => window.sessionStorage.clear());

    expect(automaticSessionWorked()).toBe(true);
  });

  it('records nothing for a session that was opened by hand', () => {
    resetAutoLogin();
    markSessionWorked();

    expect(automaticSessionWorked()).toBe(false);
  });
});

describe('counting automatic sign-ins', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  it('stops after a few automatic sign-ins in a few minutes, however long each session lasted', () => {
    const start = Date.now();
    const minute = 60 * 1000;

    // three rounds: sign in automatically, work for more than a minute, lose the session
    for (let round = 0; round < MAX_AUTO_LOGINS; round += 1) {
      const now = start + round * 1.5 * minute;

      expect(
        autoLoginProvider({ oauthActive: true, providers, now }),
        `round ${round + 1}`
      ).toBe(gateway);
      markAutoLoginAttempted(now);
      resetAutoLogin();
    }

    const fourth = start + MAX_AUTO_LOGINS * 1.5 * minute;
    expect(sessionDidNotHold(fourth)).toBe(false);
    expect(tooManyAutoLogins(fourth)).toBe(true);
    expect(autoLoginGaveUp(fourth)).toBe(true);
    expect(
      autoLoginProvider({ oauthActive: true, providers, now: fourth })
    ).toBeUndefined();

    // and resumes once those sign-ins are old enough
    const later = start + AUTO_LOGIN_WINDOW_MS + 4 * minute;
    expect(tooManyAutoLogins(later)).toBe(false);
    expect(
      autoLoginProvider({ oauthActive: true, providers, now: later })
    ).toBe(gateway);
  });

  it('ignores a history it cannot read', () => {
    window.sessionStorage.setItem(
      'portainer.OAUTH_AUTO_LOGIN_HISTORY',
      'not json'
    );
    expect(tooManyAutoLogins()).toBe(false);

    window.sessionStorage.setItem(
      'portainer.OAUTH_AUTO_LOGIN_HISTORY',
      JSON.stringify({ a: 1 })
    );
    expect(tooManyAutoLogins()).toBe(false);
  });
});

describe('autoLoginGaveUp after a logout the user asked for', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  // what leaving a session does to the session storage
  function leaveSession() {
    keepAutoLoginMarkers(() => window.sessionStorage.clear());
  }

  it('is false when the user logs out within a minute of an automatic sign-in: the session did last', () => {
    markAutoLoginAttempted();
    resetAutoLogin();

    leaveSession();
    markLoggedOut();

    expect(autoLoginGaveUp()).toBe(false);
    // and the logout still keeps the tab from signing in again
    expect(autoLoginProvider({ oauthActive: true, providers })).toBeUndefined();
  });

  it('is false after three automatic sign-ins in five minutes followed by a logout', () => {
    const start = Date.now();
    for (let round = 0; round < MAX_AUTO_LOGINS; round += 1) {
      markAutoLoginAttempted(start + round * 90 * 1000);
      resetAutoLogin();
      leaveSession();
    }
    const now = start + MAX_AUTO_LOGINS * 90 * 1000;
    expect(autoLoginGaveUp(now)).toBe(true);

    markLoggedOut();

    expect(autoLoginGaveUp(now)).toBe(false);
    expect(
      autoLoginProvider({ oauthActive: true, providers, now })
    ).toBeUndefined();
  });

  it('is false after signing in by hand and logging out, within a minute of an earlier automatic sign-in', () => {
    markAutoLoginAttempted();
    resetAutoLogin();
    leaveSession();
    markLoggedOut();

    // password or provider button
    resetAutoLogin();
    leaveSession();
    markLoggedOut();

    expect(autoLoginGaveUp()).toBe(false);
  });

  it('forgets the automatic sign-in once the user signed in by hand: losing that session is not its failure', () => {
    markAutoLoginAttempted();
    resetAutoLogin();
    expect(sessionDidNotHold()).toBe(true);

    // logs out, signs in by hand
    leaveSession();
    markLoggedOut();
    resetAutoLogin();

    expect(sessionDidNotHold()).toBe(false);
  });

  it('still counts a session that is lost without a logout', () => {
    markAutoLoginAttempted();
    resetAutoLogin();

    leaveSession();

    expect(autoLoginGaveUp()).toBe(true);
    expect(autoLoginProvider({ oauthActive: true, providers })).toBeUndefined();
  });

  it('keeps the count through a logout: the sign-ins made before it still count afterwards', () => {
    const start = Date.now();
    for (let round = 0; round < MAX_AUTO_LOGINS; round += 1) {
      markAutoLoginAttempted(start + round * 90 * 1000);
      resetAutoLogin();
      leaveSession();
    }
    markLoggedOut();

    // the user signs in by hand, and that session is lost
    resetAutoLogin();
    leaveSession();

    const now = start + MAX_AUTO_LOGINS * 90 * 1000;
    expect(tooManyAutoLogins(now)).toBe(true);
    expect(
      autoLoginProvider({ oauthActive: true, providers, now })
    ).toBeUndefined();
  });
});

describe('keepAutoLoginMarkers', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  it('keeps the markers, and only them, when the session storage is emptied', () => {
    markAutoLoginAttempted();
    resetAutoLogin();
    markLoggedOut();
    window.sessionStorage.setItem('some.session.data', 'secret');

    keepAutoLoginMarkers(() => window.sessionStorage.clear());

    expect(window.sessionStorage.getItem('some.session.data')).toBeNull();
    expect(sessionDidNotHold()).toBe(true);
    expect(autoLoginProvider({ oauthActive: true, providers })).toBeUndefined();
    expect(
      Object.keys(window.sessionStorage).every((key) =>
        key.startsWith('portainer.OAUTH_AUTO_LOGIN_')
      )
    ).toBe(true);
  });

  it('puts them back even when emptying fails', () => {
    markLoggedOut();

    expect(() =>
      keepAutoLoginMarkers(() => {
        window.sessionStorage.clear();
        throw new Error('boom');
      })
    ).toThrow('boom');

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
