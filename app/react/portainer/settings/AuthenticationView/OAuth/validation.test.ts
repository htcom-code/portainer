import { describe, expect, it } from 'vitest';

import {
  OAuthProvider,
  OAuthProviderKind,
} from '@/react/portainer/settings/types';

import { MICROSOFT_TENANT_PLACEHOLDER, newProvider } from './presets';
import {
  dropsIdentityLinks,
  identityNamespace,
  isValid,
  parseDomains,
  validatePublicURL,
  validateProvider,
  validateProviders,
} from './validation';

function provider(
  kind: OAuthProviderKind,
  values: Partial<OAuthProvider> = {}
): OAuthProvider {
  return { ...newProvider(kind), ClientID: 'client-id', ...values };
}

describe('validateProvider', () => {
  it('accepts the Google and GitHub presets once the client ID is filled', () => {
    expect(validateProvider(provider(OAuthProviderKind.Google))).toEqual({});
    expect(validateProvider(provider(OAuthProviderKind.GitHub))).toEqual({});
  });

  it('requires a client ID but no client secret', () => {
    const errors = validateProvider(
      provider(OAuthProviderKind.Google, { ClientID: '', ClientSecret: '' })
    );

    expect(errors).toEqual({ ClientID: 'A client ID is required.' });
  });

  it('requires a name, unique among the providers', () => {
    expect(
      validateProvider(provider(OAuthProviderKind.Google, { Name: '  ' })).Name
    ).toBe('A name is required.');

    expect(
      validateProvider(provider(OAuthProviderKind.Google), [
        provider(OAuthProviderKind.Custom, { Name: 'google' }),
      ]).Name
    ).toBe('Another provider already has this name.');
  });

  it('requires the tenant of a Microsoft provider', () => {
    const microsoft = provider(OAuthProviderKind.Microsoft);
    expect(microsoft.Issuer).toContain(MICROSOFT_TENANT_PLACEHOLDER);
    expect(validateProvider(microsoft).Issuer).toBe('A tenant ID is required.');

    expect(
      validateProvider({
        ...microsoft,
        Issuer: 'https://login.microsoftonline.com/my-tenant/v2.0',
        AuthorizationURI:
          'https://login.microsoftonline.com/my-tenant/oauth2/v2.0/authorize',
        AccessTokenURI:
          'https://login.microsoftonline.com/my-tenant/oauth2/v2.0/token',
        LogoutURI: '',
      })
    ).toEqual({});
  });

  it('requires an issuer for Google', () => {
    expect(
      validateProvider(provider(OAuthProviderKind.Google, { Issuer: '' }))
        .Issuer
    ).toBe('An issuer is required for this provider.');
  });

  it('requires the URLs of a custom provider', () => {
    const errors = validateProvider(
      provider(OAuthProviderKind.Custom, { Name: 'SSO', RedirectURI: '' })
    );

    expect(Object.keys(errors).sort()).toEqual([
      'AccessTokenURI',
      'AuthorizationURI',
      'RedirectURI',
      'ResourceURI',
      'UserIdentifier',
    ]);
  });

  it('does not require a resource URL when a custom provider has an issuer', () => {
    const custom = provider(OAuthProviderKind.Custom, {
      Name: 'SSO',
      AuthorizationURI: 'https://sso.example.com/authorize',
      AccessTokenURI: 'https://sso.example.com/token',
      UserIdentifier: 'email',
    });

    expect(validateProvider(custom)).toEqual({
      ResourceURI:
        'A resource URL is required when the provider has no issuer.',
    });
    expect(
      validateProvider({ ...custom, Issuer: 'https://sso.example.com' })
    ).toEqual({});
  });

  it('always requires the user API of GitHub, which is not OpenID Connect', () => {
    expect(
      validateProvider(
        provider(OAuthProviderKind.GitHub, {
          ResourceURI: '',
          Issuer: 'https://github.com',
        })
      )
    ).toEqual({
      ResourceURI:
        'A resource URL is required when the provider has no issuer.',
    });
  });

  it('requires https for everything exchanged with the provider, except on localhost', () => {
    const custom = provider(OAuthProviderKind.Custom, {
      Name: 'SSO',
      UserIdentifier: 'email',
      AuthorizationURI: 'http://sso.example.com/authorize',
      AccessTokenURI: 'http://sso.example.com/token',
      ResourceURI: 'http://sso.example.com/userinfo',
      LogoutURI: 'http://sso.example.com/logout',
      // Portainer's own address may be plain http
      RedirectURI: 'http://192.168.1.10:9000/',
    });

    expect(Object.keys(validateProvider(custom)).sort()).toEqual([
      'AccessTokenURI',
      'AuthorizationURI',
      'LogoutURI',
      'ResourceURI',
    ]);

    expect(
      validateProvider({
        ...custom,
        AuthorizationURI: 'http://localhost:8080/authorize',
        AccessTokenURI: 'http://127.0.0.1:8080/token',
        ResourceURI: 'http://[::1]:8080/userinfo',
        LogoutURI: '',
      })
    ).toEqual({});

    expect(
      validateProvider({
        ...custom,
        Issuer: 'http://sso.example.com',
      }).Issuer
    ).toBeDefined();
  });

  it('requires allowed e-mail domains to provision users from Google or GitHub', () => {
    const message =
      'Automatic user provisioning with this provider would create a user for any account in the world: set allowed e-mail domains, or turn automatic user provisioning off.';

    for (const kind of [OAuthProviderKind.Google, OAuthProviderKind.GitHub]) {
      expect(
        validateProvider(provider(kind, { OAuthAutoCreateUsers: true }))
      ).toEqual({ AllowedEmailDomains: message });

      expect(
        validateProvider(
          provider(kind, {
            OAuthAutoCreateUsers: true,
            AllowedEmailDomains: ['example.com'],
          })
        )
      ).toEqual({});
    }

    // the administrator's own identity provider decides who has an account
    expect(
      validateProvider(
        provider(OAuthProviderKind.Custom, {
          Name: 'SSO',
          Issuer: 'https://sso.example.com',
          AuthorizationURI: 'https://sso.example.com/authorize',
          AccessTokenURI: 'https://sso.example.com/token',
          UserIdentifier: 'email',
          OAuthAutoCreateUsers: true,
        })
      )
    ).toEqual({});
  });

  it('restricts a Microsoft provider by its tenant, not by e-mail', () => {
    const microsoft = provider(OAuthProviderKind.Microsoft, {
      Issuer: 'https://login.microsoftonline.com/my-tenant/v2.0',
      OAuthAutoCreateUsers: true,
    });

    expect(validateProvider(microsoft)).toEqual({});

    for (const tenant of ['common', 'organizations', 'consumers']) {
      expect(
        validateProvider({
          ...microsoft,
          Issuer: `https://login.microsoftonline.com/${tenant}/v2.0`,
        }).Issuer
      ).toMatch(/one tenant is required/);
    }

    expect(
      validateProvider({ ...microsoft, AllowedEmailDomains: ['example.com'] })
        .AllowedEmailDomains
    ).toMatch(/does not assert/);

    expect(
      validateProvider({ ...microsoft, ExistingUserMatch: 'verified_email' })
        .ExistingUserMatch
    ).toMatch(/does not assert/);
  });

  it('refuses URLs that are not http(s)', () => {
    const errors = validateProvider(
      provider(OAuthProviderKind.Google, {
        AuthorizationURI: 'javascript:alert(1)',
        AccessTokenURI: 'oauth2.googleapis.com/token',
        LogoutURI: 'logout',
      })
    );

    expect(Object.keys(errors).sort()).toEqual([
      'AccessTokenURI',
      'AuthorizationURI',
      'LogoutURI',
    ]);
  });

  it('refuses invalid e-mail domains', () => {
    expect(
      validateProvider(
        provider(OAuthProviderKind.Google, {
          AllowedEmailDomains: ['example.com', 'not a domain'],
        })
      ).AllowedEmailDomains
    ).toBe('"not a domain" is not a valid e-mail domain.');

    expect(
      validateProvider(
        provider(OAuthProviderKind.Google, {
          AllowedEmailDomains: ['localhost'],
        })
      ).AllowedEmailDomains
    ).toBeDefined();
  });
});

describe('validateProviders', () => {
  it('reports the errors of each provider at its index', () => {
    const providers = [
      provider(OAuthProviderKind.Google),
      provider(OAuthProviderKind.GitHub, { ClientID: '' }),
    ];

    expect(validateProviders(providers)).toEqual([
      {},
      { ClientID: 'A client ID is required.' },
    ]);
    expect(isValid(providers)).toBe(false);
    expect(isValid([providers[0]])).toBe(true);
    expect(isValid([])).toBe(true);
  });

  it('flags both providers that share a name', () => {
    const errors = validateProviders([
      provider(OAuthProviderKind.Google),
      provider(OAuthProviderKind.Google),
    ]);

    expect(errors.map((e) => e.Name)).toEqual([
      'Another provider already has this name.',
      'Another provider already has this name.',
    ]);
  });
});

describe('parseDomains', () => {
  it('splits on spaces and commas, lowercases and drops a leading @', () => {
    expect(
      parseDomains(' Example.com, @example.org  corp.example.net,')
    ).toEqual(['example.com', 'example.org', 'corp.example.net']);
    expect(parseDomains('')).toEqual([]);
  });
});

describe('newProvider', () => {
  it('does not attach first logins to existing users by default', () => {
    expect(newProvider(OAuthProviderKind.Google).ExistingUserMatch).toBe(
      'none'
    );
    expect(newProvider(OAuthProviderKind.GitHub).ExistingUserMatch).toBe(
      'none'
    );
  });

  it('uses the scopes GitHub knows, and the e-mail scope needed for the verified address', () => {
    expect(newProvider(OAuthProviderKind.GitHub).Scopes).toBe(
      'read:user user:email'
    );
  });
});

describe('dropsIdentityLinks', () => {
  const custom = provider(OAuthProviderKind.Custom, {
    ID: 'default',
    Name: 'SSO',
    AuthorizationURI: 'https://sso.example.com/authorize',
    AccessTokenURI: 'https://sso.example.com/token',
    ResourceURI: 'https://sso.example.com/userinfo',
    UserIdentifier: 'email',
  });

  it('is false for a provider that was never saved', () => {
    expect(dropsIdentityLinks(custom, undefined)).toBe(false);
  });

  it.each([
    ['name', { Name: 'Other' }, false],
    ['scopes', { Scopes: 'a b' }, false],
    ['client of a provider without issuer', { ClientID: 'other' }, false],
    [
      'path of the resource URL',
      { ResourceURI: 'https://sso.example.com/v2/me' },
      false,
    ],
    ['user identifier', { UserIdentifier: 'preferred_username' }, true],
    [
      'host of the resource URL',
      { ResourceURI: 'https://other.example.com/userinfo' },
      true,
    ],
    ['issuer added', { Issuer: 'https://sso.example.com' }, true],
    ['kind', { Kind: OAuthProviderKind.GitHub }, true],
  ] as const)('%s', (_, edit, expected) => {
    expect(dropsIdentityLinks({ ...custom, ...edit }, custom)).toBe(expected);
  });

  it('follows the rules of the server for OpenID Connect providers', () => {
    const google = provider(OAuthProviderKind.Google);
    expect(identityNamespace(google)).toBe('oidc|https://accounts.google.com');
    expect(dropsIdentityLinks({ ...google, ClientID: 'rotated' }, google)).toBe(
      false
    );
    expect(
      dropsIdentityLinks({ ...google, Issuer: `${google.Issuer}/` }, google)
    ).toBe(false);

    // Microsoft subjects are pairwise: another application, other subjects
    const microsoft = provider(OAuthProviderKind.Microsoft, {
      Issuer: 'https://login.microsoftonline.com/my-tenant/v2.0',
    });
    expect(
      dropsIdentityLinks({ ...microsoft, ClientID: 'other' }, microsoft)
    ).toBe(true);
  });
});

describe('validatePublicURL', () => {
  it.each([
    '',
    '  ',
    'https://gateway.example.com',
    'https://gateway.example.com/',
    'https://gateway.example.com/tools/portainer/',
    'http://192.168.1.10:9000',
  ])('accepts %j', (value) => {
    expect(validatePublicURL(value)).toBeUndefined();
  });

  it.each([
    'gateway.example.com/portainer',
    '/portainer',
    'ftp://gateway.example.com',
    'javascript:alert(1)',
    'https://user:password@gateway.example.com',
    'https://gateway.example.com/portainer?x=1',
    'https://gateway.example.com/portainer#!/auth',
    'https://gateway.example.com/a/../b',
    'https://gateway.example.com//portainer',
    'https://gateway.example.com/port ainer',
  ])('refuses %j', (value) => {
    expect(validatePublicURL(value)).toBeDefined();
  });
});
