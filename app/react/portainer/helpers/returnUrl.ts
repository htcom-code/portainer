import { get, set, keyBuilder } from '@/react/hooks/useLocalStorage';
import { isPublicRoute } from '@/react/auth/publicRoutes';

const KEY = 'RETURN_URL';

/**
 * Whether an address may be remembered as the place to come back to after a login.
 * Never a route that needs no session (the logout, the login screens, the first set-up): the login would
 * "return" to it. This is the only rule for what is stored and for what is followed, whoever asks.
 */
export function isReturnable(url: unknown): url is string {
  return typeof url === 'string' && url !== '' && !isPublicRoute(url);
}

/** Remembers where to come back to after the login. Ignores what must not be come back to */
export function storeReturnUrl(url: string): void {
  if (!isReturnable(url)) {
    return;
  }

  set(KEY, url);
}

/**
 * Where to come back to after the login, or null. The stored value is checked again here, so that a
 * value written by an earlier version, or by anything else, does no harm.
 */
export function getReturnUrl(): string | null {
  const url = get<unknown>(KEY, null);
  if (url === null || url === undefined) {
    return null;
  }

  if (!isReturnable(url)) {
    cleanReturnUrl();
    return null;
  }

  return url;
}

export function cleanReturnUrl(): void {
  localStorage.removeItem(keyBuilder(KEY));
}
