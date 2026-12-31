import {
  OAuthProvider,
  OAuthProviderKind,
  OAuthUserMatch,
} from '@/react/portainer/settings/types';

import { isValidUrl } from '@@/form-components/validate-url';

import { MICROSOFT_TENANT_PLACEHOLDER } from './presets';

export type ProviderErrors = Partial<Record<keyof OAuthProvider, string>>;

const DOMAIN_REGEXP =
  /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

/** Same rule as the server (api/oauth/github_org.go): an organization, or an organization/team */
const ORGANIZATION_REGEXP = /^[a-z0-9][a-z0-9_-]*(\/[a-z0-9_][a-z0-9_-]*)?$/;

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

export function parseOrganizations(value: string) {
  // the entries are written like the domains are
  return parseDomains(value);
}

/** Portainer's own address: http or https */
function isHttpUrl(value: string) {
  return isValidUrl(
    value,
    (url) => url.protocol === 'https:' || url.protocol === 'http:'
  );
}

/** An address of the provider: https, or http for a loopback address only */
function isProviderUrl(value: string) {
  return isValidUrl(
    value,
    (url) =>
      url.protocol === 'https:' ||
      (url.protocol === 'http:' &&
        ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
  );
}

const HTTPS_ONLY = 'It must use https (http is only accepted for localhost).';

/** Google and GitHub let any account in the world through their login */
export function isPublicProvider(provider: Pick<OAuthProvider, 'Kind'>) {
  return (
    provider.Kind === OAuthProviderKind.Google ||
    provider.Kind === OAuthProviderKind.GitHub
  );
}

/** The issuer of a Microsoft provider must name one tenant, which is what restricts who signs in */
export function isMicrosoftTenantIssuer(issuer: string) {
  const match = issuer.match(/^https:\/\/[^/]+\/([^/]+)\/v2\.0\/?$/);

  return (
    !!match &&
    !['common', 'organizations', 'consumers'].includes(match[1].toLowerCase())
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

  if (!isProviderUrl(provider.AuthorizationURI)) {
    errors.AuthorizationURI = `A valid authorization URL is required. ${HTTPS_ONLY}`;
  }

  if (!isProviderUrl(provider.AccessTokenURI)) {
    errors.AccessTokenURI = `A valid access token URL is required. ${HTTPS_ONLY}`;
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
    } else if (provider.Issuer && !isProviderUrl(provider.Issuer)) {
      errors.Issuer = `The issuer must be a valid URL. ${HTTPS_ONLY}`;
    } else if (provider.Issuer.includes(MICROSOFT_TENANT_PLACEHOLDER)) {
      errors.Issuer = 'A tenant ID is required.';
    } else if (
      provider.Kind === OAuthProviderKind.Microsoft &&
      !isMicrosoftTenantIssuer(provider.Issuer)
    ) {
      errors.Issuer =
        'The ID of one tenant is required: the tenant is what restricts who can sign in. "common", "organizations" and "consumers" accept any Microsoft account.';
    }
  }

  if (!isOIDC(provider) && !provider.ResourceURI) {
    errors.ResourceURI =
      'A resource URL is required when the provider has no issuer.';
  } else if (provider.ResourceURI && !isProviderUrl(provider.ResourceURI)) {
    errors.ResourceURI = `The resource URL must be a valid URL. ${HTTPS_ONLY}`;
  }

  if (provider.LogoutURI && !isProviderUrl(provider.LogoutURI)) {
    errors.LogoutURI = `The logout URL must be a valid URL. ${HTTPS_ONLY}`;
  }

  const invalidOrganization = provider.AllowedGitHubOrganizations.find(
    (organization) => !ORGANIZATION_REGEXP.test(organization)
  );
  if (invalidOrganization) {
    errors.AllowedGitHubOrganizations = `"${invalidOrganization}" is not an organization or organization/team.`;
  }

  const isRestricted =
    provider.AllowedEmailDomains.length > 0 ||
    provider.AllowedGitHubOrganizations.length > 0;
  const restriction =
    provider.Kind === OAuthProviderKind.GitHub
      ? 'set allowed organizations or e-mail domains'
      : 'set allowed e-mail domains';

  const invalidDomain = provider.AllowedEmailDomains.find(
    (domain) => !DOMAIN_REGEXP.test(domain)
  );
  if (invalidDomain) {
    errors.AllowedEmailDomains = `"${invalidDomain}" is not a valid e-mail domain.`;
  } else if (
    isPublicProvider(provider) &&
    provider.OAuthAutoCreateUsers &&
    !isRestricted
  ) {
    // any Google or GitHub account in the world would get a user, in the default team
    errors.AllowedEmailDomains = `Automatic user provisioning with this provider would create a user for any account in the world: ${restriction}, or turn automatic user provisioning off.`;
  }

  if (
    isPublicProvider(provider) &&
    provider.ExistingUserMatch === OAuthUserMatch.Username &&
    !isRestricted
  ) {
    errors.ExistingUserMatch = `With this provider, anyone in the world who gets the name of a user would sign in as that user: ${restriction}, or choose another option.`;
  }

  if (provider.Kind === OAuthProviderKind.Microsoft) {
    // Microsoft tokens carry no email_verified claim, so neither could ever pass
    if (provider.AllowedEmailDomains.length > 0) {
      errors.AllowedEmailDomains =
        'Microsoft does not assert that an e-mail address is verified: restrict access with the tenant instead.';
    }

    if (provider.ExistingUserMatch === OAuthUserMatch.VerifiedEmail) {
      errors.ExistingUserMatch =
        'Microsoft does not assert that an e-mail address is verified, so users cannot be matched by verified e-mail.';
    }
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

function host(value: string) {
  try {
    return new URL(value).host.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * What the subjects of a provider are relative to; mirrors IdentityNamespace in api/oauth/providers.go.
 * When it changes for a saved provider, the server removes the identity links of that provider.
 */
export function identityNamespace(
  provider: Pick<
    OAuthProvider,
    'Kind' | 'Issuer' | 'ClientID' | 'ResourceURI' | 'UserIdentifier'
  >
) {
  if (isOIDC(provider)) {
    const issuer = provider.Issuer.replace(/\/$/, '');

    return provider.Kind === OAuthProviderKind.Microsoft
      ? `oidc|${issuer}|${provider.ClientID}`
      : `oidc|${issuer}`;
  }

  if (provider.Kind === OAuthProviderKind.GitHub) {
    return `github|${host(provider.ResourceURI)}`;
  }

  return `oauth2|${host(provider.ResourceURI)}|${provider.UserIdentifier}`;
}

/** Whether saving this edit of a saved provider removes its identity links */
export function dropsIdentityLinks(
  provider: OAuthProvider,
  saved: OAuthProvider | undefined
) {
  return !!saved && identityNamespace(provider) !== identityNamespace(saved);
}

const PUBLIC_URL_MESSAGE =
  'Enter the address users reach Portainer at: https://host or https://host/path, without query or fragment.';

/**
 * Same rule as publicurl.Normalize on the server: http or https, a host, an optional path made of plain
 * segments, nothing else. Letter case and trailing slashes are accepted (the server normalizes them).
 * Empty is valid: no public URL.
 */
export function validatePublicURL(value: string) {
  const trimmed = value.trim();
  if (!trimmed) {
    return undefined;
  }

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return PUBLIC_URL_MESSAGE;
  }

  if (
    (url.protocol !== 'https:' && url.protocol !== 'http:') ||
    !url.hostname ||
    url.username ||
    url.password ||
    trimmed.includes('?') ||
    trimmed.includes('#')
  ) {
    return PUBLIC_URL_MESSAGE;
  }

  // The path as written, not as the browser would clean it: "a/../b" and "a//b" are refused by the server
  const written = trimmed.replace(/^[a-z]+:\/\/[^/]*/i, '').replace(/\/+$/, '');

  const plain = written
    .split('/')
    .slice(1)
    .every(
      (segment) =>
        segment !== '' &&
        segment !== '.' &&
        segment !== '..' &&
        // what the server sees once the path is encoded: anything outside plain ASCII becomes %xx
        /^[\x21-\x7e]+$/.test(segment) &&
        !/[;,%\\"<>^`{|}]/.test(segment)
    );

  return plain ? undefined : PUBLIC_URL_MESSAGE;
}

function hostOf(address: string) {
  try {
    return new URL(address).host;
  } catch {
    return undefined;
  }
}

/** The public URL as the server stores it: scheme and host lowered, no trailing slash */
export function normalizePublicURL(value: string) {
  const trimmed = value.trim().replace(/\/+$/, '');
  const match = trimmed.match(/^([a-z]+:\/\/[^/]*)(.*)$/i);

  return match ? match[1].toLowerCase() + match[2] : trimmed;
}

/**
 * Tells when a public URL names the host this page is viewed through, with a path (not the root) other
 * than the one the page is under. That is a public URL that cannot be right: the host is the same, so the administrator
 * is coming through it, and the page knows its own path. Saving it would scope the session cookie of
 * everyone coming through that host to a path the browser never asks for.
 * Returns the two paths, or undefined when there is nothing to object to.
 */
export function publicUrlPathMismatch(
  value: string,
  origin: string,
  basePath: string
) {
  if (!value.trim() || validatePublicURL(value)) {
    return undefined;
  }

  const normalized = normalizePublicURL(value);
  const match = normalized.match(/^([a-z]+:\/\/[^/]*)(.*)$/);
  if (!match) {
    return undefined;
  }

  if (hostOf(match[1]) !== hostOf(origin)) {
    return undefined;
  }

  const configuredPath = match[2] || '/';
  const pagePath = basePath.replace(/\/+$/, '') || '/';

  // A public URL at the root of the host scopes nothing: cookies get Path=/ there, as without public URL,
  // and this page keeps working whatever path it is under. Any other path must be this page's own: the
  // session cookie and the cookie of an OAuth login are set for exactly that path.
  if (configuredPath === '/' || configuredPath === pagePath) {
    return undefined;
  }

  return { configuredPath, pagePath };
}
