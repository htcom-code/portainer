import { beforeEach, describe, expect, it } from 'vitest';

import { keyBuilder } from '@/react/hooks/useLocalStorage';

import {
  cleanReturnUrl,
  getReturnUrl,
  isReturnable,
  storeReturnUrl,
} from './returnUrl';

const KEY = keyBuilder('RETURN_URL');

describe('return URL', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('remembers a place to come back to', () => {
    storeReturnUrl('/#!/users');
    expect(getReturnUrl()).toBe('/#!/users');

    storeReturnUrl('/addons/portainer-run/services');
    expect(getReturnUrl()).toBe('/addons/portainer-run/services');

    cleanReturnUrl();
    expect(getReturnUrl()).toBeNull();
  });

  // A login that came back to the logout route signed the user out the moment they signed in
  it.each([
    '#!/logout',
    '/#!/logout',
    '/portainer/#!/logout',
    '/portainer/?x=1#!/logout?error=y',
    '#/logout',
    '#!/auth',
    '/#!/auth?auto_login=false',
    '#!/internal-auth',
    '#!/init/admin',
    '',
  ])('never stores %j', (url) => {
    storeReturnUrl('/#!/users');
    storeReturnUrl(url);

    // and what was there is not replaced by it
    expect(getReturnUrl()).toBe('/#!/users');
    expect(isReturnable(url)).toBe(false);
  });

  it.each(['/#!/logout', '#!/auth', '/portainer/#!/logout?error='])(
    'never returns %j, even when it is already in the storage of the browser',
    (url) => {
      // written by an earlier version, or by anything else
      localStorage.setItem(KEY, JSON.stringify(url));

      expect(getReturnUrl()).toBeNull();
      expect(localStorage.getItem(KEY)).toBeNull();
    }
  );

  it('ignores a stored value that is not a string', () => {
    localStorage.setItem(KEY, JSON.stringify({ url: '/#!/users' }));

    expect(getReturnUrl()).toBeNull();
  });
});
