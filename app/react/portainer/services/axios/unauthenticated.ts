import { storeReturnUrl } from '@/react/portainer/helpers/returnUrl';
import { isPublicRoute } from '@/react/auth/publicRoutes';

/**
 * Whether the displayed route needs a session. The route is compared whole: "/settings/auth" is the
 * authentication settings, not the login screen "/auth", and losing the session there must be handled
 * like anywhere else.
 */
export function routeRequiresAuthentication(hash = window.location.hash) {
  return !isPublicRoute(hash || '#');
}

/**
 * Remembers the displayed route so that the login that follows comes back to it. Only a route of this
 * application is kept ("#!/..."), never an address: it is replayed through the router after the login.
 * What may be stored at all is decided by storeReturnUrl.
 */
export function rememberRoute(hash = window.location.hash) {
  if (/^#!\/[^/]/.test(hash)) {
    storeReturnUrl(hash);
  }
}

let isLeaving = false;

/**
 * The session is gone (expired, revoked, never there) while a route that needs one is displayed: remember
 * the route, and leave through the logout route, which cleans up and shows the login screen. That route
 * only calls the provider's logout for a logout the user asked for.
 * Returns whether the application is leaving. `reload` is replaced in tests.
 */
export function leaveForLogin(reload: () => void = reloadPage) {
  if (isLeaving || !routeRequiresAuthentication()) {
    return false;
  }

  isLeaving = true;
  // eslint-disable-next-line no-console
  console.error('Unauthorized request, logging out');
  rememberRoute();
  window.location.hash = '!/logout';
  reload();

  return true;
}

/** A new page starts with a clean slate; tests that simulate the reload call this */
export function resetLeaving() {
  isLeaving = false;
}

function reloadPage() {
  window.location.reload();
}
