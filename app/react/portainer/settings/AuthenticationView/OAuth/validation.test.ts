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
  publicUrlPathMismatch,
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
    for (const kind of [OAuthProviderKind.Google, OAuthProviderKind.GitHub]) {
      expect(
        validateProvider(provider(kind, { OAuthAutoCreateUsers: true }))
      ).toEqual({
        AllowedEmailDomains: expect.stringMatching(/any account in the world/),
      });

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

  it('requires allowed e-mail domains to match users by name from Google or GitHub', () => {
    for (const kind of [OAuthProviderKind.Google, OAuthProviderKind.GitHub]) {
      expect(
        validateProvider(provider(kind, { ExistingUserMatch: 'username' }))
          .ExistingUserMatch
      ).toMatch(/anyone in the world/);

      expect(
        validateProvider(
          provider(kind, {
            ExistingUserMatch: 'username',
            AllowedEmailDomains: ['example.com'],
          })
        )
      ).toEqual({});
    }
  });

  it('accepts allowed organizations as the restriction of a GitHub provider', () => {
    function github(...organizations: string[]) {
      return validateProvider(
        provider(OAuthProviderKind.GitHub, {
          OAuthAutoCreateUsers: true,
          ExistingUserMatch: 'username',
          AllowedGitHubOrganizations: organizations,
        })
      );
    }

    expect(github('my-company')).toEqual({});
    expect(github('my-company/platform_team', 'other')).toEqual({});
    expect(github('my-company/').AllowedGitHubOrganizations).toBeDefined();
    expect(github('a/b/c').AllowedGitHubOrganizations).toBeDefined();
    expect(github().AllowedEmailDomains).toMatch(/organizations/);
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
  // what publicurl.Normalize accepts on the server
  it.each([
    '',
    '  ',
    'https://gateway.example.com',
    'https://gateway.example.com/',
    'https://gateway.example.com/tools/portainer/',
    'https://gateway.example.com/portainer//',
    'HTTPS://GW.Example.com/Portainer',
    'http://192.168.1.10:9000',
    'https://gateway.example.com:8443/portainer',
  ])('accepts %j', (value) => {
    expect(validatePublicURL(value)).toBeUndefined();
  });

  // and what it refuses
  it.each([
    'gateway.example.com/portainer',
    '/portainer',
    'ftp://gateway.example.com',
    'javascript:alert(1)',
    'https://user:password@gateway.example.com',
    'https://gateway.example.com/portainer?x=1',
    'https://gateway.example.com/portainer?',
    'https://gateway.example.com/portainer#!/auth',
    'https://gateway.example.com/a/../b',
    'https://gateway.example.com/./portainer',
    'https://gateway.example.com//portainer',
    'https://gateway.example.com/port ainer',
    'https://gateway.example.com/port;ainer',
    'https://gateway.example.com/port%2Fainer',
    'https://gateway.example.com/portäiner',
  ])('refuses %j', (value) => {
    expect(validatePublicURL(value)).toBeDefined();
  });
});

describe('publicUrlPathMismatch', () => {
  const origin = 'https://gateway.example.com';

  it('is undefined when the public URL is the address of the page', () => {
    expect(
      publicUrlPathMismatch(
        'https://gateway.example.com/portainer',
        origin,
        '/portainer/'
      )
    ).toBeUndefined();
    expect(
      publicUrlPathMismatch(
        'HTTPS://Gateway.Example.com/portainer/',
        origin,
        '/portainer/'
      )
    ).toBeUndefined();
    expect(
      publicUrlPathMismatch('https://gateway.example.com', origin, '/')
    ).toBeUndefined();
  });

  it('reports another path on the host the page is viewed through', () => {
    expect(
      publicUrlPathMismatch(
        'https://gateway.example.com/portaner',
        origin,
        '/portainer/'
      )
    ).toEqual({ configuredPath: '/portaner', pagePath: '/portainer' });
    expect(
      publicUrlPathMismatch(
        'https://gateway.example.com/portainer',
        origin,
        '/'
      )
    ).toEqual({ configuredPath: '/portainer', pagePath: '/' });
    // paths keep their letter case on the server
    expect(
      publicUrlPathMismatch(
        'https://gateway.example.com/Portainer',
        origin,
        '/portainer/'
      )
    ).toBeDefined();
  });

  it('says nothing about the root of the host: cookies get Path=/ and the page keeps working', () => {
    expect(
      publicUrlPathMismatch(
        'https://gateway.example.com',
        origin,
        '/portainer/'
      )
    ).toBeUndefined();
    expect(
      publicUrlPathMismatch(
        'https://gateway.example.com/',
        origin,
        '/tools/portainer/'
      )
    ).toBeUndefined();
  });

  it('reports a path that only contains the path of the page: the cookie of an OAuth login would miss', () => {
    expect(
      publicUrlPathMismatch(
        'https://gateway.example.com/tools',
        origin,
        '/tools/portainer/'
      )
    ).toEqual({ configuredPath: '/tools', pagePath: '/tools/portainer' });
  });

  it('says nothing about another host: the administrator may be at the address of Portainer itself', () => {
    expect(
      publicUrlPathMismatch(
        'https://gateway.example.com/portainer',
        'https://10.0.0.5:9443',
        '/'
      )
    ).toBeUndefined();
    expect(
      publicUrlPathMismatch(
        'https://gateway.example.com/portainer',
        'https://gateway.example.com:9443',
        '/'
      )
    ).toBeUndefined();
  });

  it('says nothing about an empty or invalid public URL', () => {
    expect(publicUrlPathMismatch('', origin, '/portainer/')).toBeUndefined();
    expect(
      publicUrlPathMismatch('not a url', origin, '/portainer/')
    ).toBeUndefined();
  });
});
