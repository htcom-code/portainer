/**
 * Sends the browser to the application's redirect URI. It is a navigation and not a form post: the
 * content security policy of Portainer only allows forms to post to Portainer itself.
 */
export function leaveTo(url: string) {
  window.location.assign(url);
}
