import {
  OAuthProvider,
  OAuthProviderKind,
} from '@/react/portainer/settings/types';

import { isValidUrl } from '@@/form-components/validate-url';

import { MICROSOFT_TENANT_PLACEHOLDER } from './presets';

export type ProviderErrors = Partial<Record<keyof OAuthProvider, string>>;

const DOMAIN_REGEXP =
  /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

/** Google and Microsoft are always OpenID Connect; GitHub never is */
export function isOIDC(provider: Pick<OAuthProvider, 'Kind' | 'Issuer'>) {
  return provider.Kind !== OAuthProviderKind.GitHub && !!provider.Issuer;
}

export function parseDomains(value: string) {
  return value
    .split(/[\s,]+/)
    .map((domain) => domain.trim().replace(/^@/, '').toLowerCase())
    .filter((domain) => domain !== '');
}

function isHttpUrl(value: string) {
  return isValidUrl(
    value,
    (url) => url.protocol === 'https:' || url.protocol === 'http:'
  );
}

/**
 * Mirrors the checks of the server (api/oauth/providers.go) so that the form says what is wrong
 * before the settings are sent.
 */
export function validateProvider(
  provider: OAuthProvider,
  others: OAuthProvider[] = []
): ProviderErrors {
  const errors: ProviderErrors = {};

  const name = provider.Name.trim();
  if (!name) {
    errors.Name = 'A name is required.';
  } else if (name.length > 64) {
    errors.Name = 'The name must be at most 64 characters long.';
  } else if (
    others.some(
      (other) => other.Name.trim().toLowerCase() === name.toLowerCase()
    )
  ) {
    errors.Name = 'Another provider already has this name.';
  }

  if (!provider.ClientID) {
    errors.ClientID = 'A client ID is required.';
  }

  if (!provider.UserIdentifier) {
    errors.UserIdentifier = 'A user identifier is required.';
  }

  if (!isHttpUrl(provider.AuthorizationURI)) {
    errors.AuthorizationURI = 'A valid authorization URL is required.';
  }

  if (!isHttpUrl(provider.AccessTokenURI)) {
    errors.AccessTokenURI = 'A valid access token URL is required.';
  }

  if (!isHttpUrl(provider.RedirectURI)) {
    errors.RedirectURI = 'A valid redirect URL is required.';
  }

  const needsIssuer =
    provider.Kind === OAuthProviderKind.Google ||
    provider.Kind === OAuthProviderKind.Microsoft;

  if (provider.Kind !== OAuthProviderKind.GitHub) {
    if (needsIssuer && !provider.Issuer) {
      errors.Issuer = 'An issuer is required for this provider.';
    } else if (provider.Issuer && !isHttpUrl(provider.Issuer)) {
      errors.Issuer = 'The issuer must be a valid URL.';
    } else if (provider.Issuer.includes(MICROSOFT_TENANT_PLACEHOLDER)) {
      errors.Issuer = 'A tenant ID is required.';
    }
  }

  if (!isOIDC(provider) && !provider.ResourceURI) {
    errors.ResourceURI =
      'A resource URL is required when the provider has no issuer.';
  } else if (provider.ResourceURI && !isHttpUrl(provider.ResourceURI)) {
    errors.ResourceURI = 'The resource URL must be a valid URL.';
  }

  if (provider.LogoutURI && !isHttpUrl(provider.LogoutURI)) {
    errors.LogoutURI = 'The logout URL must be a valid URL.';
  }

  const invalidDomain = provider.AllowedEmailDomains.find(
    (domain) => !DOMAIN_REGEXP.test(domain)
  );
  if (invalidDomain) {
    errors.AllowedEmailDomains = `"${invalidDomain}" is not a valid e-mail domain.`;
  }

  return errors;
}

/** The errors of every provider of the list, in the order of the list */
export function validateProviders(providers: OAuthProvider[]) {
  return providers.map((provider, index) =>
    validateProvider(
      provider,
      providers.filter((_, otherIndex) => otherIndex !== index)
    )
  );
}

export function isValid(providers: OAuthProvider[]) {
  return validateProviders(providers).every(
    (errors) => Object.keys(errors).length === 0
  );
}
