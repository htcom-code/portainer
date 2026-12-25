import { baseHref } from '@/portainer/helpers/pathHelper';
import { PublicOAuthProvider } from '@/react/portainer/settings/types';

/**
 * Portainer can be reached at more than one address: through a gateway and at its own. A provider sends
 * the browser back to one fixed address, its redirect URL, and the login that was started can only be
 * completed there: the cookie that carries it is not sent anywhere else.
 */

/** The address of the application as this browser sees it, with its trailing slash */
export function currentAddress() {
  return normalize(window.location.origin + baseHref());
}

/** Whether a login through the provider, started here, would come back here */
export function completesHere(
  provider: Pick<PublicOAuthProvider, 'RedirectURI'>,
  here = currentAddress()
) {
  // an older server does not say: assume it does, as before
  if (!provider.RedirectURI) {
    return true;
  }

  return normalize(provider.RedirectURI) === here;
}

/**
 * Where the button of a provider leads. Normally the relative login path. At an address the provider does
 * not come back to, the login is started at the address it does come back to instead: the user ends up
 * signed in there, rather than facing an "invalid state" error here.
 */
export function loginHref(
  provider: Pick<PublicOAuthProvider, 'LoginURL' | 'RedirectURI'>,
  here = currentAddress()
) {
  if (completesHere(provider, here) || !isHttpUrl(provider.RedirectURI)) {
    return provider.LoginURL;
  }

  return normalize(provider.RedirectURI || '') + provider.LoginURL;
}

function isHttpUrl(value?: string) {
  try {
    return ['http:', 'https:'].includes(new URL(value || '').protocol);
  } catch {
    return false;
  }
}

function normalize(address: string) {
  try {
    const url = new URL(address);

    return `${url.origin}${url.pathname.replace(/\/+$/, '')}/`;
  } catch {
    return address;
  }
}
