import { describe, expect, it } from 'vitest';

import {
  OAuthProvider,
  OAuthProviderKind,
} from '@/react/portainer/settings/types';

import { MICROSOFT_TENANT_PLACEHOLDER, newProvider } from './presets';
import {
  isValid,
  parseDomains,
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
