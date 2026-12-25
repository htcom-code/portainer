import { storeReturnUrl } from '@/react/portainer/helpers/returnUrl';

/**
 * Routes that do not need a session. A 401 received while one of them is displayed is not a lost
 * session: there is nothing to leave.
 */
const UNAUTHENTICATED_ROUTES = [
  '/logout',
  '/internal-auth',
  '/auth',
  '/init/admin',
];

/** The route in a location hash: "#!/settings/auth?x=1" -> "/settings/auth" */
export function routeOf(hash: string) {
  return hash.replace(/^#!?/, '').split('?')[0].replace(/\/+$/, '') || '/';
}

/**
 * Whether the displayed route needs a session. The route is compared whole: "/settings/auth" is the
 * authentication settings, not the login screen "/auth", and losing the session there must be handled
 * like anywhere else.
 */
export function routeRequiresAuthentication(hash = window.location.hash) {
  return !UNAUTHENTICATED_ROUTES.includes(routeOf(hash));
}

/**
 * Remembers the displayed route so that the login that follows comes back to it. Only a route of this
 * application is kept ("#!/..."), never an address: it is replayed through the router after the login.
 */
export function rememberRoute(hash = window.location.hash) {
  if (/^#!\/[^/]/.test(hash) && routeRequiresAuthentication(hash)) {
    storeReturnUrl(hash);
  }
}
