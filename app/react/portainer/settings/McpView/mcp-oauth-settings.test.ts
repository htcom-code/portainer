import {
  defaultDocumentHosts,
  isUsablePublicUrl,
  lines,
  redirectUriError,
  riskyOAuthChanges,
  toOAuthFormValues,
  toOAuthPayload,
  validateOAuth,
} from './mcp-oauth-settings';

describe('mcp-oauth-settings', () => {
  it('shows the default hosts until the setting is saved, and none once it was saved empty', () => {
    expect(toOAuthFormValues(undefined)).toEqual({
      enabled: false,
      documentHosts: defaultDocumentHosts.join('\n'),
      clients: [],
    });

    expect(
      toOAuthFormValues({
        Enabled: true,
        ClientDocumentHosts: null,
        Clients: null,
      }).documentHosts
    ).toBe('claude.ai\nvscode.dev');

    expect(
      toOAuthFormValues({ Enabled: true, ClientDocumentHosts: [], Clients: [] })
        .documentHosts
    ).toBe('');
  });

  it('sends an empty host list as empty, not as the default', () => {
    const payload = toOAuthPayload({
      enabled: true,
      documentHosts: '  \n',
      clients: [],
    });

    expect(payload.MCPSettings.OAuth.ClientDocumentHosts).toEqual([]);
  });

  it('builds the payload from the form', () => {
    expect(
      toOAuthPayload({
        enabled: true,
        documentHosts: 'Claude.AI\n\n vscode.dev ',
        clients: [
          {
            id: ' inspector ',
            name: ' Inspector ',
            redirectUris: 'http://localhost/callback\nhttps://a.example/cb',
          },
        ],
      })
    ).toEqual({
      MCPSettings: {
        OAuth: {
          Enabled: true,
          ClientDocumentHosts: ['claude.ai', 'vscode.dev'],
          Clients: [
            {
              ID: 'inspector',
              Name: 'Inspector',
              RedirectURIs: [
                'http://localhost/callback',
                'https://a.example/cb',
              ],
            },
          ],
        },
      },
    });
  });

  it('round-trips stored settings', () => {
    const stored = {
      Enabled: true,
      ClientDocumentHosts: ['claude.ai'],
      Clients: [{ ID: 'a', Name: 'A', RedirectURIs: ['http://127.0.0.1/cb'] }],
    };

    expect(toOAuthPayload(toOAuthFormValues(stored)).MCPSettings.OAuth).toEqual(
      stored
    );
  });

  it('splits lines and commas', () => {
    expect(lines(' a \n\nb, c\n')).toEqual(['a', 'b', 'c']);
  });

  it.each([
    ['https://gateway.example.com/portainer', true],
    ['http://localhost:9000', true],
    ['http://127.0.0.1:9000/portainer', true],
    ['http://gateway.example.com', false],
    ['http://localhost.example.com', false],
    ['', false],
    ['not a url', false],
  ])('public URL %s usable: %s', (url, usable) => {
    expect(isUsablePublicUrl(url)).toBe(usable);
  });

  it.each([
    ['https://claude.ai/api/mcp/auth_callback', true],
    ['http://localhost/callback', true],
    ['http://127.0.0.1:33418/', true],
    ['http://example.com/callback', false],
    ['http://localhost.example.com/callback', false],
    ['https://example.com/cb#x', false],
    ['https://*.example.com/cb', false],
    ['https://user@example.com/cb', false],
    ['myapp://callback', false],
    ['nonsense', false],
  ])('redirect URI %s valid: %s', (uri, valid) => {
    expect(redirectUriError(uri) === '').toBe(valid);
  });

  describe('validateOAuth', () => {
    const client = { id: 'a', name: 'A', redirectUris: 'http://localhost/cb' };
    const base = { enabled: true, documentHosts: 'claude.ai', clients: [] };

    it('accepts a valid form', () => {
      expect(validateOAuth({ ...base, clients: [client] })).toBe('');
      expect(validateOAuth({ ...base, documentHosts: '' })).toBe('');
    });

    it.each([
      ['https://claude.ai'],
      ['claude.ai:8443'],
      ['claude.ai/oauth'],
      ['169.254.169.254'],
      ['localhost'],
      ['*.example.com'],
    ])('refuses %s as host', (host) => {
      expect(validateOAuth({ ...base, documentHosts: host })).toMatch(
        /is not a host name/
      );
    });

    it.each([
      [{ ...client, id: '' }, /needs a client ID/],
      [{ ...client, id: 'my client' }, /must not hold spaces/],
      [{ ...client, id: 'https://claude.ai/x' }, /must not be an address/],
      [{ ...client, name: ' ' }, /needs a name/],
      [{ ...client, redirectUris: '' }, /at least one redirect URI/],
      [{ ...client, redirectUris: 'http://example.com/cb' }, /https:\/\//],
    ])('refuses a client %#', (invalid, message) => {
      expect(validateOAuth({ ...base, clients: [invalid] })).toMatch(message);
    });

    it('refuses a client ID registered twice', () => {
      expect(validateOAuth({ ...base, clients: [client, client] })).toMatch(
        /registered twice/
      );
    });
  });

  describe('riskyOAuthChanges', () => {
    const before = {
      enabled: false,
      documentHosts: 'claude.ai\nvscode.dev',
      clients: [{ id: 'a', name: 'A', redirectUris: 'http://localhost/cb' }],
    };

    it('asks for nothing when nothing is widened', () => {
      expect(riskyOAuthChanges(before, before)).toEqual([]);
      expect(
        riskyOAuthChanges(
          { ...before, enabled: true },
          { enabled: false, documentHosts: 'claude.ai', clients: [] }
        )
      ).toEqual([]);
    });

    it('names the switch, added hosts and new clients', () => {
      const changes = riskyOAuthChanges(before, {
        enabled: true,
        documentHosts: 'claude.ai\nvscode.dev\nExample.com',
        clients: [
          ...before.clients,
          { id: 'b', name: 'B', redirectUris: 'http://localhost/cb' },
        ],
      });

      expect(changes).toHaveLength(3);
      expect(changes[0]).toMatch(/^Sign-in with OAuth:/);
      expect(changes[1]).toMatch(/example\.com/);
      expect(changes[1]).not.toMatch(/claude\.ai/);
      expect(changes[2]).toMatch(/^Registered clients: b /);
    });

    it('names the redirect URIs added to a registered client', () => {
      const changes = riskyOAuthChanges(before, {
        ...before,
        clients: [
          {
            id: ' a ',
            name: 'Renamed',
            redirectUris: 'http://localhost/cb\nhttps://new.example/cb',
          },
        ],
      });

      expect(changes).toHaveLength(1);
      expect(changes[0]).toMatch(/^Redirect URIs of a:.*new\.example\/cb/);
      expect(changes[0]).not.toMatch(/localhost/);
    });

    it('asks nothing when redirect URIs are removed or reordered', () => {
      const two = {
        ...before,
        clients: [
          {
            id: 'a',
            name: 'A',
            redirectUris: 'http://localhost/cb\nhttps://b/',
          },
        ],
      };

      expect(riskyOAuthChanges(two, before)).toEqual([]);
      expect(
        riskyOAuthChanges(two, {
          ...two,
          clients: [
            {
              id: 'a',
              name: 'A',
              redirectUris: 'https://b/\nhttp://localhost/cb',
            },
          ],
        })
      ).toEqual([]);
    });
  });
});
