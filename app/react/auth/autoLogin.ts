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
 *  - an automatic sign-in succeeded moments ago and the user is back here without a session. Either the
 *    session never held in this browser (its cookie is not coming back), and signing in again would go
 *    round in circles through the provider; or it worked and was lost soon after, for instance because
 *    the session at the gateway ended. The second case is retried once;
 *  - several automatic sign-ins were made in this tab within a few minutes, however long each session
 *    lasted: something keeps ending the session (a request that is answered 401 every time), and every
 *    round costs the login rate limit of the server, which bans an address for an hour;
 *  - there is a message to show (a refused login);
 *  - the provider does not send the browser back to this address (Portainer reached at its own address
 *    while the provider returns to the gateway): the login could not complete here, and this address is
 *    the one an administrator uses when the gateway or the provider is broken.
 *
 * The markers live in sessionStorage: they belong to the tab, survive the trip to the provider and back,
 * and are gone with the tab, so that the next visit signs in automatically again. The application empties
 * sessionStorage whenever it leaves a session, lost sessions included: that must go through
 * keepAutoLoginMarkers, or the markers are gone exactly when they are needed.
 */
const ATTEMPTED_KEY = 'portainer.OAUTH_AUTO_LOGIN_ATTEMPTED';
const LOGGED_OUT_KEY = 'portainer.OAUTH_AUTO_LOGIN_LOGGED_OUT';
const SUCCEEDED_KEY = 'portainer.OAUTH_AUTO_LOGIN_SUCCEEDED_AT';
const WORKED_KEY = 'portainer.OAUTH_AUTO_LOGIN_SESSION_WORKED';
const HISTORY_KEY = 'portainer.OAUTH_AUTO_LOGIN_HISTORY';

const MARKER_KEYS = [
  ATTEMPTED_KEY,
  LOGGED_OUT_KEY,
  SUCCEEDED_KEY,
  WORKED_KEY,
  HISTORY_KEY,
];

/** At most this many automatic sign-ins in one tab... */
export const MAX_AUTO_LOGINS = 3;
/** ...within this time */
export const AUTO_LOGIN_WINDOW_MS = 5 * 60 * 1000;

/**
 * A session that worked but was lost within MIN_SESSION_MS is renewed automatically only while fewer
 * sign-ins than this were made within the window: the first one, and one retry
 */
const MAX_SHORT_SESSIONS = 2;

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

  if (shortSessionStops(now) || tooManyAutoLogins(now)) {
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
export function markAutoLoginAttempted(now = Date.now()) {
  write(ATTEMPTED_KEY);

  try {
    const history = [...autoLoginHistory(now), now];
    window.sessionStorage.setItem(HISTORY_KEY, JSON.stringify(history));
  } catch {
    // no storage: read() then answers that an attempt was made, which stops automatic sign-in
  }
}

/** The times of the automatic sign-ins made in this tab within the window */
function autoLoginHistory(now: number): number[] {
  try {
    const stored: unknown = JSON.parse(
      window.sessionStorage.getItem(HISTORY_KEY) || '[]'
    );

    return Array.isArray(stored)
      ? stored.filter(
          (at): at is number =>
            typeof at === 'number' && now - at < AUTO_LOGIN_WINDOW_MS
        )
      : [];
  } catch {
    return [];
  }
}

/** Whether this tab already signed in automatically as often as it may within the window */
export function tooManyAutoLogins(now = Date.now()) {
  return autoLoginHistory(now).length >= MAX_AUTO_LOGINS;
}

/**
 * Whether automatic sign-in is being held back because sessions it opens do not last. The login screen
 * says so instead of silently doing nothing.
 */
export function autoLoginGaveUp(now = Date.now()) {
  // After a logout the user asked for, automatic sign-in is held back because of that logout. The session
  // did last: it was ended on purpose, however recently it had been opened.
  if (wasLoggedOut()) {
    return false;
  }

  return shortSessionStops(now) || tooManyAutoLogins(now);
}

/**
 * Whether a session that ended moments after an automatic sign-in keeps the tab from signing in again.
 * One that never worked always does. One that worked is renewed once, so that the user returns to the
 * page; when that one is lost as quickly, something keeps ending the sessions.
 */
function shortSessionStops(now = Date.now()) {
  if (!sessionDidNotHold(now)) {
    return false;
  }

  return (
    !automaticSessionWorked() ||
    autoLoginHistory(now).length >= MAX_SHORT_SESSIONS
  );
}

/**
 * Call when a page that was just loaded finds a session: the browser does send the session back. Only
 * recorded for a session that was opened automatically.
 */
export function markSessionWorked() {
  try {
    if (window.sessionStorage.getItem(SUCCEEDED_KEY) !== null) {
      window.sessionStorage.setItem(WORKED_KEY, '1');
    }
  } catch {
    // no storage: automatic sign-in is off anyway
  }
}

/** Whether the last session opened automatically was accepted by the server on a later page load */
export function automaticSessionWorked() {
  try {
    return window.sessionStorage.getItem(WORKED_KEY) !== null;
  } catch {
    return false;
  }
}

/**
 * Runs something that empties sessionStorage (leaving a session does) and puts the markers of automatic
 * sign-in back. They are not session data: they are what the login screen needs to know right after a
 * session ended, a lost session above all.
 */
export function keepAutoLoginMarkers(clear: () => void) {
  const kept: Array<[string, string]> = [];

  try {
    MARKER_KEYS.forEach((key) => {
      const value = window.sessionStorage.getItem(key);
      if (value !== null) {
        kept.push([key, value]);
      }
    });
  } catch {
    // no storage: nothing to keep
  }

  try {
    clear();
  } finally {
    try {
      kept.forEach(([key, value]) => window.sessionStorage.setItem(key, value));
    } catch {
      // no storage
    }
  }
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
    } else {
      // this session was opened by hand: what becomes of it says nothing about automatic sign-in. The
      // count of automatic sign-ins is kept, it is what bounds a loop.
      window.sessionStorage.removeItem(SUCCEEDED_KEY);
    }

    // whether the new session works is not known yet
    window.sessionStorage.removeItem(WORKED_KEY);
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
