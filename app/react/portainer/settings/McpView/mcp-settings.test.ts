import {
  defaultProfiles,
  invalidLimit,
  riskyChanges,
  toFormValues,
  toSettingsPayload,
} from './mcp-settings';

const noLimits = {
  TimeoutSeconds: 0,
  MaxResponseCharacters: 0,
  GuidanceTTLSeconds: 0,
  MaxCallsPerUser: 0,
  MaxCalls: 0,
};

const restrictive = toFormValues(false, undefined);

describe('toFormValues', () => {
  it('shows everything off for an instance that never stored MCP settings', () => {
    expect(restrictive).toEqual({
      enabled: false,
      allowWrites: false,
      enableProxy: false,
      extraProtection: false,
      exposeSecretValues: false,
      guidance: true,
      profiles: defaultProfiles,
      extraTags: '',
      limits: noLimits,
    });
  });

  it('shows stored settings as they are', () => {
    expect(
      toFormValues(true, {
        AllowWrites: true,
        EnableProxy: true,
        ExposeSecretValues: false,
        DisableGuidance: true,
        Profiles: ['EDGE'],
        ExtraProtection: true,
        ExtraTags: ['webhooks', 'ssl'],
        TimeoutSeconds: 600,
      })
    ).toEqual({
      enabled: true,
      allowWrites: true,
      enableProxy: true,
      extraProtection: true,
      exposeSecretValues: false,
      guidance: false,
      profiles: ['EDGE'],
      extraTags: 'webhooks, ssl',
      limits: { ...noLimits, TimeoutSeconds: 600 },
    });
  });
});

describe('toSettingsPayload', () => {
  it('sends every field, with guidance inverted', () => {
    expect(
      toSettingsPayload({
        ...restrictive,
        enabled: true,
        guidance: false,
        extraTags: ' webhooks, ,ssl',
      })
    ).toEqual({
      EnableMCPServer: true,
      MCPSettings: {
        AllowWrites: false,
        EnableProxy: false,
        ExtraProtection: false,
        ExposeSecretValues: false,
        DisableGuidance: true,
        Profiles: defaultProfiles,
        ExtraTags: ['webhooks', 'ssl'],
        ...noLimits,
      },
    });
  });
});

describe('riskyChanges', () => {
  it('is empty when nothing is widened', () => {
    expect(
      riskyChanges(restrictive, { ...restrictive, enabled: true })
    ).toEqual([]);
    expect(
      riskyChanges(
        { ...restrictive, allowWrites: true },
        { ...restrictive, allowWrites: false }
      )
    ).toEqual([]);
  });

  it('names each switch that is turned on', () => {
    const changes = riskyChanges(restrictive, {
      ...restrictive,
      allowWrites: true,
      enableProxy: true,
      exposeSecretValues: true,
    });

    expect(changes).toHaveLength(3);
    expect(changes[0]).toMatch(/^Writes:/);
    expect(changes[1]).toMatch(/^Proxies:/);
    expect(changes[2]).toMatch(/^Secret values:/);
  });

  it('does not ask again for a switch that was already on', () => {
    const on = { ...restrictive, allowWrites: true };

    expect(riskyChanges(on, { ...on, enableProxy: true })).toHaveLength(1);
  });

  it('asks when the endpoint is enabled with a switch that is on', () => {
    const open = { ...restrictive, allowWrites: true, enableProxy: true };

    expect(riskyChanges(open, { ...open, enabled: true })).toHaveLength(2);
  });

  it('asks when the additional protection is turned off', () => {
    const before = { ...restrictive, extraProtection: true };

    expect(riskyChanges(before, restrictive)).toEqual([
      expect.stringMatching(/^No additional protection:/),
    ]);
    expect(riskyChanges(restrictive, before)).toEqual([]);
  });
});

describe('invalidLimit', () => {
  it('accepts the default and values in range', () => {
    expect(invalidLimit(noLimits)).toBeUndefined();
    expect(invalidLimit({ ...noLimits, TimeoutSeconds: 3600 })).toBeUndefined();
  });

  it.each([-1, 1.5, 3601])('names the limit that is %s', (value) => {
    expect(invalidLimit({ ...noLimits, TimeoutSeconds: value })?.name).toBe(
      'TimeoutSeconds'
    );
  });
});
