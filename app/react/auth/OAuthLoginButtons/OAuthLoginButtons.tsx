import { LogIn } from 'lucide-react';

import Microsoft from '@/assets/ico/vendor/microsoft.svg?c';
import Google from '@/assets/ico/vendor/google.svg?c';
import Github from '@/assets/ico/vendor/github.svg?c';
import {
  OAuthProviderKind,
  PublicOAuthProvider,
} from '@/react/portainer/settings/types';

import { Icon } from '@@/Icon';

import { completesHere, loginHref } from '../loginAddress';

interface Props {
  providers?: PublicOAuthProvider[];
  /** Called before the browser leaves for the provider */
  onSelect?(provider: PublicOAuthProvider): void;
}

const icons = {
  [OAuthProviderKind.Google]: Google,
  [OAuthProviderKind.GitHub]: Github,
  [OAuthProviderKind.Microsoft]: Microsoft,
  [OAuthProviderKind.Custom]: LogIn,
} as const;

/**
 * One button per OAuth provider of the public settings. A button is a plain link to the server,
 * which starts the login (state, PKCE, nonce) and redirects to the provider. The link is relative
 * so that it follows the base of the page when Portainer is served under a sub-path; at an address the
 * provider does not return to, it leads to the address it does return to (see loginAddress.ts).
 */
export function OAuthLoginButtons({ providers = [], onSelect }: Props) {
  if (providers.length === 0) {
    return null;
  }

  // The address the logins of these providers continue at, when it is not this one
  const elsewhere = [
    ...new Set(
      providers
        .filter((provider) => !completesHere(provider))
        .map((provider) => provider.RedirectURI)
    ),
  ];

  return (
    <div className="flex w-full flex-col gap-2">
      {providers.map((provider) => (
        <a
          key={provider.ID}
          href={loginHref(provider)}
          className="btn btn-primary btn-lg btn-block !ml-0 flex items-center justify-center gap-2"
          data-cy={`auth-oauth-login-${provider.ID}`}
          onClick={() => onSelect?.(provider)}
        >
          <Icon icon={icons[provider.Kind] || LogIn} />
          Login with {provider.Name}
        </a>
      ))}

      {elsewhere.map((address) => (
        <p
          key={address}
          className="text-muted small !mb-0 text-center"
          data-cy="auth-oauth-continues-at"
        >
          Continues at {address}
        </p>
      ))}
    </div>
  );
}
