import { PublicOAuthProvider } from '@/react/portainer/settings/types';

import { completesHere } from './loginAddress';

/**
 * Automatic sign-in: when a provider is marked for it, the login screen goes to that provider without
 * waiting for a click, so that a user who already has a session at the provider (from the gateway in
 * front of Portainer, typically) enters directly.
 *
 * The redirection must never trap anyone on the way to the login screen, so it only happens when
 * nothing says otherwise:
 *  - the address asks for the login screen (auto_login=false), which keeps the internal form reachable;
 *  - the user logged out in this tab: sending them straight back in would undo the logout;
 *  - an automatic attempt was already made in this tab and did not end in a session: the provider
 *    returned an error, the account was refused, the user came back... Trying again would loop;
 *  - an automatic sign-in succeeded moments ago and the user is back here without a session: the session
 *    does not hold in this browser (its cookie is not coming back), and signing in again would go round
 *    in circles through the provider;
 *  - there is a message to show (a refused login);
 *  - the provider does not send the browser back to this address (Portainer reached at its own address
 *    while the provider returns to the gateway): the login could not complete here, and this address is
 *    the one an administrator uses when the gateway or the provider is broken.
 *
 * The two markers live in sessionStorage: they belong to the tab, survive the trip to the provider and
 * back, and are gone with the tab, so that the next visit signs in automatically again.
 */
const ATTEMPTED_KEY = 'portainer.OAUTH_AUTO_LOGIN_ATTEMPTED';
const LOGGED_OUT_KEY = 'portainer.OAUTH_AUTO_LOGIN_LOGGED_OUT';
const SUCCEEDED_KEY = 'portainer.OAUTH_AUTO_LOGIN_SUCCEEDED_AT';

/** A session opened automatically is expected to last longer than this */
const MIN_SESSION_MS = 60 * 1000;

/** The parameter that asks for the login screen, in the query string or in the route */
export const AUTO_LOGIN_PARAMETER = 'auto_login';

interface Context {
  /** OAuth is the authentication method */
  oauthActive: boolean;
  providers: PublicOAuthProvider[];
  /** A message is about to be shown on the login screen */
  reason?: string;
  /** window.location.search and window.location.hash */
  search?: string;
  hash?: string;
  /** The address of the application in this browser; defaults to the current one */
  here?: string;
  /** The current time, in milliseconds; defaults to now */
  now?: number;
}

/** The provider to go to right away, or undefined to show the login screen */
export function autoLoginProvider({
  oauthActive,
  providers,
  reason,
  search = '',
  hash = '',
  here,
  now,
}: Context) {
  if (!oauthActive || reason) {
    return undefined;
  }

  if (isAutoLoginSkipped(search, hash) || wasAttempted() || wasLoggedOut()) {
    return undefined;
  }

  if (sessionDidNotHold(now)) {
    return undefined;
  }

  return providers.find(
    (provider) =>
      provider.AutoLogin && provider.LoginURL && completesHere(provider, here)
  );
}

/** auto_login=false (or 0, no, off) in the query string, or after the route: #!/auth?auto_login=false */
export function isAutoLoginSkipped(search: string, hash: string) {
  const hashQuery = hash.includes('?') ? hash.slice(hash.indexOf('?')) : '';

  return [search, hashQuery].some((query) => {
    const value = new URLSearchParams(query).get(AUTO_LOGIN_PARAMETER);

    return (
      value !== null &&
      ['false', '0', 'no', 'off'].includes(value.toLowerCase())
    );
  });
}

/** Call right before leaving for the provider on an automatic sign-in */
export function markAutoLoginAttempted() {
  write(ATTEMPTED_KEY);
}

/** Call when the session ends: logout or expiry */
export function markLoggedOut() {
  write(LOGGED_OUT_KEY);
}

/**
 * Call when a session opens: the next time the login screen shows up without a session (expiry, a new
 * visit), it may sign in automatically again.
 */
export function resetAutoLogin() {
  try {
    if (window.sessionStorage.getItem(ATTEMPTED_KEY) !== null) {
      // this session was opened automatically: remember when, to notice if it does not hold
      window.sessionStorage.setItem(SUCCEEDED_KEY, String(Date.now()));
    }

    window.sessionStorage.removeItem(ATTEMPTED_KEY);
    window.sessionStorage.removeItem(LOGGED_OUT_KEY);
  } catch {
    // no storage: nothing was written either
  }
}

/** Whether an automatic sign-in succeeded moments ago although there is no session now */
export function sessionDidNotHold(now = Date.now()) {
  try {
    const succeededAt = Number(window.sessionStorage.getItem(SUCCEEDED_KEY));

    return succeededAt > 0 && now - succeededAt < MIN_SESSION_MS;
  } catch {
    return true;
  }
}

function wasAttempted() {
  return read(ATTEMPTED_KEY);
}

function wasLoggedOut() {
  return read(LOGGED_OUT_KEY);
}

function write(key: string) {
  try {
    window.sessionStorage.setItem(key, '1');
  } catch {
    // Without storage the markers cannot be kept. autoLoginProvider then finds none and would redirect
    // every time: read() answers "true" in that case, which turns automatic sign-in off.
  }
}

function read(key: string) {
  try {
    return window.sessionStorage.getItem(key) !== null;
  } catch {
    return true;
  }
}
