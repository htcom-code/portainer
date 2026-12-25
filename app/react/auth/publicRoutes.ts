/**
 * The routes of the application that need no session: the login screens, the logout, the first set-up.
 *
 * They are named in one place because two things depend on them and must agree:
 *  - a 401 received while one of them is displayed is not a lost session (there is nothing to leave);
 *  - none of them is ever a place to come back to after a login. A login that "returned" to the logout
 *    route signed the user out the moment they signed in.
 */
export const PUBLIC_ROUTES = [
  '/logout',
  '/internal-auth',
  '/auth',
  '/init/admin',
];

/**
 * The route named by an address of this application, in any spelling: "#!/users", "/#!/users",
 * "/portainer/?x=1#!/users?page=2", "https://host/portainer/#!/users/", "#/users" all give "/users".
 * An address without "#" names no route: undefined. "#", "#!" and "#!/" give "/".
 */
export function routeOf(address: string): string | undefined {
  const hashAt = address.indexOf('#');
  if (hashAt === -1) {
    return undefined;
  }

  const route = address
    .slice(hashAt + 1)
    .replace(/^!/, '')
    .split('?')[0]
    .replace(/\/+$/, '');

  return route.startsWith('/') ? route : `/${route}`;
}

/** Whether an address names a route that needs no session */
export function isPublicRoute(address: string) {
  const route = routeOf(address);

  return route !== undefined && PUBLIC_ROUTES.includes(route);
}
