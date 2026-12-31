import { baseHref } from '@/portainer/helpers/pathHelper';
import {
  OAuthProvider,
  OAuthProviderKind,
  OAuthStyle,
  OAuthUserMatch,
} from '@/react/portainer/settings/types';

export const MICROSOFT_TENANT_PLACEHOLDER = 'TENANT_ID';

type Preset = Pick<
  OAuthProvider,
  | 'Name'
  | 'Issuer'
  | 'AuthorizationURI'
  | 'AccessTokenURI'
  | 'ResourceURI'
  | 'LogoutURI'
  | 'UserIdentifier'
  | 'Scopes'
  | 'AuthStyle'
>;

/**
 * Default values of each kind of provider.
 * Google and Microsoft are OpenID Connect: the server verifies their id_token against the issuer.
 * GitHub is OAuth2: the server reads the identity from the GitHub API.
 */
export const presets: Record<OAuthProviderKind, Preset> = {
  [OAuthProviderKind.Google]: {
    Name: 'Google',
    Issuer: 'https://accounts.google.com',
    AuthorizationURI: 'https://accounts.google.com/o/oauth2/v2/auth',
    AccessTokenURI: 'https://oauth2.googleapis.com/token',
    ResourceURI: '',
    LogoutURI: '',
    UserIdentifier: 'email',
    Scopes: 'openid email profile',
    AuthStyle: OAuthStyle.InParams,
  },
  [OAuthProviderKind.GitHub]: {
    Name: 'GitHub',
    Issuer: '',
    AuthorizationURI: 'https://github.com/login/oauth/authorize',
    AccessTokenURI: 'https://github.com/login/oauth/access_token',
    ResourceURI: 'https://api.github.com/user',
    LogoutURI: '',
    UserIdentifier: 'login',
    Scopes: 'read:user user:email',
    AuthStyle: OAuthStyle.InParams,
  },
  [OAuthProviderKind.Microsoft]: microsoftPreset(MICROSOFT_TENANT_PLACEHOLDER),
  [OAuthProviderKind.Custom]: {
    Name: '',
    Issuer: '',
    AuthorizationURI: '',
    AccessTokenURI: '',
    ResourceURI: '',
    LogoutURI: '',
    UserIdentifier: '',
    Scopes: '',
    AuthStyle: OAuthStyle.AutoDetect,
  },
};

export function microsoftPreset(tenantId: string): Preset {
  const base = `https://login.microsoftonline.com/${tenantId}`;

  return {
    Name: 'Microsoft',
    Issuer: `${base}/v2.0`,
    AuthorizationURI: `${base}/oauth2/v2.0/authorize`,
    AccessTokenURI: `${base}/oauth2/v2.0/token`,
    ResourceURI: '',
    LogoutURI: `${base}/oauth2/v2.0/logout`,
    UserIdentifier: 'preferred_username',
    Scopes: 'openid profile email',
    AuthStyle: OAuthStyle.InParams,
  };
}

/** The tenant of a Microsoft provider, read back from its issuer */
export function microsoftTenant(provider: Pick<OAuthProvider, 'Issuer'>) {
  const match = provider.Issuer.match(
    /^https:\/\/login\.microsoftonline\.com\/([^/]+)\/v2\.0$/
  );

  return match && match[1] !== MICROSOFT_TENANT_PLACEHOLDER ? match[1] : '';
}

/**
 * The redirect URL to register at the provider: the application root, sub-path included.
 * The public URL says it when it is configured; otherwise it is the address the administrator is
 * looking at, which is right unless they came another way than the users do.
 */
export function defaultRedirectURI(publicURL = '') {
  if (publicURL) {
    return `${publicURL.replace(/\/+$/, '')}/`;
  }

  return window.location.origin + baseHref();
}

export function newProvider(
  kind: OAuthProviderKind,
  publicURL = ''
): OAuthProvider {
  return {
    // the server generates the identifier
    ID: '',
    Kind: kind,
    ClientID: '',
    ClientSecret: '',
    RedirectURI: defaultRedirectURI(publicURL),
    OAuthAutoCreateUsers: false,
    DefaultTeamID: 0,
    SSO: true,
    // a first login is not attached to an existing user unless the administrator decides so
    ExistingUserMatch: OAuthUserMatch.None,
    AllowedEmailDomains: [],
    AllowedGitHubOrganizations: [],
    RequireApproval: false,
    AutoLogin: false,
    ...presets[kind],
  };
}

export const kindOptions = [
  { value: OAuthProviderKind.Google, label: 'Google' },
  { value: OAuthProviderKind.GitHub, label: 'GitHub' },
  { value: OAuthProviderKind.Microsoft, label: 'Microsoft' },
  { value: OAuthProviderKind.Custom, label: 'Custom' },
] as const;
