import {
  defaultProfiles,
  riskyChanges,
  toFormValues,
  toSettingsPayload,
} from './mcp-settings';

const restrictive = toFormValues(false, undefined);

describe('toFormValues', () => {
  it('shows the restrictive defaults for an instance that never stored MCP settings', () => {
    expect(restrictive).toEqual({
      enabled: false,
      allowWrites: false,
      enableProxy: false,
      exposeSecretValues: false,
      guidance: true,
      profiles: defaultProfiles,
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
      })
    ).toEqual({
      enabled: true,
      allowWrites: true,
      enableProxy: true,
      exposeSecretValues: false,
      guidance: false,
      profiles: ['EDGE'],
    });
  });
});

describe('toSettingsPayload', () => {
  it('sends every field, with guidance inverted', () => {
    expect(
      toSettingsPayload({ ...restrictive, enabled: true, guidance: false })
    ).toEqual({
      EnableMCPServer: true,
      MCPSettings: {
        AllowWrites: false,
        EnableProxy: false,
        ExposeSecretValues: false,
        DisableGuidance: true,
        Profiles: defaultProfiles,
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
});
