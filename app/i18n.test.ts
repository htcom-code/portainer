import { describe, expect, it, vi } from 'vitest';
import i18next from 'i18next';

import { localesPath } from './i18n';

vi.mock('i18next', () => {
  const chain = { use: vi.fn(), init: vi.fn() };
  chain.use.mockReturnValue(chain);

  return { default: chain };
});
vi.mock('i18next-http-backend', () => ({ default: {} }));
vi.mock('i18next-browser-languagedetector', () => ({ default: {} }));
vi.mock('react-i18next', () => ({ initReactI18next: {} }));

describe('localesPath', () => {
  it('stays inside the application when it is served under a sub-path', () => {
    expect(localesPath('/')).toBe('/locales/{{lng}}/{{ns}}.json');
    expect(localesPath('/portainer/')).toBe(
      '/portainer/locales/{{lng}}/{{ns}}.json'
    );
    expect(localesPath('/portainer')).toBe(
      '/portainer/locales/{{lng}}/{{ns}}.json'
    );
    expect(localesPath('/tools/portainer/')).toBe(
      '/tools/portainer/locales/{{lng}}/{{ns}}.json'
    );
  });

  it('is what the translation backend is configured with', () => {
    expect(vi.mocked(i18next.init).mock.calls[0][0]).toMatchObject({
      backend: { loadPath: '/locales/{{lng}}/{{ns}}.json' },
    });
  });
});
