import { describe, expect, it } from 'vitest';

import { completesHere, loginHref } from './loginAddress';

const gateway = 'https://gateway.example.com/portainer/';
const direct = 'https://10.0.0.5:9443/';

const provider = {
  LoginURL: 'api/auth/oauth/login?provider=sso',
  RedirectURI: 'https://gateway.example.com/portainer/',
};

describe('completesHere', () => {
  it('is true at the address the provider returns to', () => {
    expect(completesHere(provider, gateway)).toBe(true);
    expect(
      completesHere(
        { RedirectURI: 'https://gateway.example.com/portainer' },
        gateway
      )
    ).toBe(true);
    expect(
      completesHere(
        { RedirectURI: 'https://GATEWAY.example.com:443/portainer/' },
        gateway
      )
    ).toBe(true);
  });

  it('is false anywhere else', () => {
    expect(completesHere(provider, direct)).toBe(false);
    expect(
      completesHere(provider, 'http://gateway.example.com/portainer/')
    ).toBe(false);
    expect(completesHere(provider, 'https://gateway.example.com/')).toBe(false);
    expect(
      completesHere(provider, 'https://gateway.example.com:9443/portainer/')
    ).toBe(false);
  });

  it('is assumed when the server does not say where the provider returns', () => {
    expect(completesHere({}, direct)).toBe(true);
    expect(completesHere({ RedirectURI: '' }, direct)).toBe(true);
  });
});

describe('loginHref', () => {
  it('is the relative login path where the login completes', () => {
    expect(loginHref(provider, gateway)).toBe(
      'api/auth/oauth/login?provider=sso'
    );
  });

  it('starts the login at the address the provider returns to, from any other address', () => {
    expect(loginHref(provider, direct)).toBe(
      'https://gateway.example.com/portainer/api/auth/oauth/login?provider=sso'
    );
  });

  it('never builds a link from something that is not an http(s) address', () => {
    expect(
      loginHref({ ...provider, RedirectURI: 'javascript:alert(1)' }, direct)
    ).toBe('api/auth/oauth/login?provider=sso');
  });
});
