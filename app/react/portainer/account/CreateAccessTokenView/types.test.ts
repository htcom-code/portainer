import { parseEndOfDay, toApiKeyPayload } from './types';

const now = new Date('2026-01-10T12:00:00Z');
const nowSeconds = Math.floor(now.getTime() / 1000);

const base = {
  password: 'p',
  description: 'ci',
  expiry: 'never',
  expiryDate: '',
  readOnly: false,
};

describe('toApiKeyPayload', () => {
  it('sends no expiry for a token that never expires', () => {
    expect(toApiKeyPayload(base, now)).toEqual({
      password: 'p',
      description: 'ci',
      expiresAt: 0,
      readOnly: false,
    });
  });

  it('counts a preset from now', () => {
    expect(toApiKeyPayload({ ...base, expiry: '30' }, now).expiresAt).toBe(
      nowSeconds + 30 * 24 * 60 * 60
    );
  });

  it('takes the end of the chosen day for a date', () => {
    const payload = toApiKeyPayload(
      { ...base, expiry: 'custom', expiryDate: '2026-03-01', readOnly: true },
      now
    );

    expect(payload.expiresAt).toBe(
      Math.floor(new Date(2026, 2, 1, 23, 59, 59).getTime() / 1000)
    );
    expect(payload.readOnly).toBe(true);
  });

  it('ignores a date when a preset is selected', () => {
    expect(
      toApiKeyPayload(
        { ...base, expiry: 'never', expiryDate: '2026-03-01' },
        now
      ).expiresAt
    ).toBe(0);
  });
});

describe('parseEndOfDay', () => {
  it('refuses what is not a date', () => {
    expect(parseEndOfDay('')).toBeUndefined();
    expect(parseEndOfDay(undefined)).toBeUndefined();
    expect(parseEndOfDay('tomorrow')).toBeUndefined();
  });
});
