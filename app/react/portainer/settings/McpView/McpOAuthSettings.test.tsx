import { http, HttpResponse } from 'msw';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { server } from '@/setup-tests/server';
import { UserViewModel } from '@/portainer/models/user';
import { withTestRouter } from '@/react/test-utils/withRouter';
import { withUserProvider } from '@/react/test-utils/withUserProvider';
import { withTestQueryProvider } from '@/react/test-utils/withTestQuery';

import { McpOAuthSettings } from './McpOAuthSettings';

const base = {
  EnableMCPServer: true,
  PublicURL: 'https://gateway.example.com/portainer',
  MCPSettings: {
    AllowWrites: false,
    EnableProxy: false,
    ExposeSecretValues: false,
    DisableGuidance: false,
    Profiles: null,
  },
};

function setup(settings: object) {
  const saved: unknown[] = [];

  server.use(
    http.get('/api/settings', () => HttpResponse.json(settings)),
    http.get('/api/oauth/grants', () => HttpResponse.json([])),
    http.put('/api/settings', async ({ request }) => {
      saved.push(await request.json());

      return HttpResponse.json(settings);
    })
  );

  const user = new UserViewModel({ Username: 'admin', Id: 1, Role: 1 });
  const Wrapped = withTestQueryProvider(
    withUserProvider(withTestRouter(McpOAuthSettings), user)
  );

  render(<Wrapped />);

  return saved;
}

function saveButton() {
  return screen.getByRole('button', { name: 'Save OAuth settings' });
}

async function loaded() {
  await screen.findByText(
    /Clients find the authorization server|needs a public URL/
  );
}

describe('McpOAuthSettings', () => {
  it('shows the addresses under the public URL and the default hosts', async () => {
    setup(base);
    await loaded();

    expect(
      screen.getByText('https://gateway.example.com/portainer/api/oauth')
    ).toBeVisible();
    expect(screen.getByLabelText('Hosts of client documents')).toHaveValue(
      'claude.ai\nvscode.dev'
    );
    expect(saveButton()).toBeDisabled();
  });

  it('saves only the OAuth settings, with what was entered', async () => {
    const saved = setup(base);
    const user = userEvent.setup();
    await loaded();

    await user.click(
      screen.getByRole('checkbox', { name: 'Enable sign-in with OAuth' })
    );

    const hosts = screen.getByLabelText('Hosts of client documents');
    await user.clear(hosts);
    await user.type(hosts, 'claude.ai');

    await user.click(screen.getByRole('button', { name: 'Register a client' }));
    await user.type(screen.getByLabelText('Client ID'), 'inspector');
    await user.type(screen.getByLabelText('Name shown to users'), 'Inspector');
    await user.type(
      screen.getByLabelText('Redirect URIs, one per line'),
      'http://localhost/callback'
    );

    await user.click(saveButton());

    // Switching it on and accepting a new client are confirmed first
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/^Sign-in with OAuth:/)).toBeVisible();
    expect(
      within(dialog).getByText(/^Registered clients: inspector/)
    ).toBeVisible();
    expect(saved).toHaveLength(0);
    await user.click(within(dialog).getByRole('button', { name: 'Turn on' }));

    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0]).toEqual({
      MCPSettings: {
        OAuth: {
          Enabled: true,
          ClientDocumentHosts: ['claude.ai'],
          Clients: [
            {
              ID: 'inspector',
              Name: 'Inspector',
              RedirectURIs: ['http://localhost/callback'],
            },
          ],
        },
      },
    });
  });

  it('names the problem and does not save an invalid client', async () => {
    const saved = setup(base);
    const user = userEvent.setup();
    await loaded();

    await user.click(screen.getByRole('button', { name: 'Register a client' }));
    await user.type(screen.getByLabelText('Client ID'), 'inspector');
    await user.type(screen.getByLabelText('Name shown to users'), 'Inspector');
    await user.type(
      screen.getByLabelText('Redirect URIs, one per line'),
      'http://example.com/callback'
    );

    expect(screen.getByText(/must start with https:\/\//)).toBeVisible();
    expect(saveButton()).toBeDisabled();
    expect(saved).toHaveLength(0);
  });

  it.each([
    ['no public URL', ''],
    ['a public URL without https', 'http://gateway.example.com/portainer'],
  ])('cannot be switched on with %s', async (_, publicUrl) => {
    setup({ ...base, PublicURL: publicUrl });
    await loaded();

    expect(screen.getByText(/needs a public URL/)).toBeVisible();
    expect(
      screen.getByRole('checkbox', { name: 'Enable sign-in with OAuth' })
    ).toBeDisabled();
    expect(
      screen.queryByText(/Clients find the authorization server/)
    ).not.toBeInTheDocument();
  });

  it('can still be switched off after the public URL became unusable', async () => {
    const saved = setup({
      ...base,
      PublicURL: '',
      MCPSettings: {
        ...base.MCPSettings,
        OAuth: { Enabled: true, ClientDocumentHosts: null, Clients: null },
      },
    });
    const user = userEvent.setup();
    await loaded();

    const enabled = screen.getByRole('checkbox', {
      name: 'Enable sign-in with OAuth',
    });
    await waitFor(() => expect(enabled).toBeChecked());
    expect(enabled).toBeEnabled();

    await user.click(enabled);
    await user.click(saveButton());

    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0]).toMatchObject({
      MCPSettings: { OAuth: { Enabled: false } },
    });
  });

  it('does not save what was not confirmed', async () => {
    const saved = setup(base);
    const user = userEvent.setup();
    await loaded();

    const hosts = screen.getByLabelText('Hosts of client documents');
    await user.type(hosts, '{enter}example.com');
    await user.click(saveButton());

    const dialog = await screen.findByRole('dialog');
    expect(
      within(dialog).getByText(/^Hosts of client documents:.*example\.com/)
    ).toBeVisible();
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));

    await waitFor(() =>
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    );
    expect(saved).toHaveLength(0);
  });

  it('asks before a redirect URI is added to a registered client', async () => {
    const saved = setup({
      ...base,
      MCPSettings: {
        ...base.MCPSettings,
        OAuth: {
          Enabled: true,
          ClientDocumentHosts: [],
          Clients: [
            {
              ID: 'inspector',
              Name: 'Inspector',
              RedirectURIs: ['http://localhost/callback'],
            },
          ],
        },
      },
    });
    const user = userEvent.setup();
    await loaded();

    await user.type(
      screen.getByLabelText('Redirect URIs, one per line'),
      '{enter}https://new.example/callback'
    );
    await user.click(saveButton());

    const dialog = await screen.findByRole('dialog');
    expect(
      within(dialog).getByText(/^Redirect URIs of inspector:.*new\.example/)
    ).toBeVisible();
    expect(saved).toHaveLength(0);

    await user.click(within(dialog).getByRole('button', { name: 'Turn on' }));
    await waitFor(() => expect(saved).toHaveLength(1));
  });

  it('says that it has no effect while the MCP endpoint is off', async () => {
    setup({ ...base, EnableMCPServer: false });
    const user = userEvent.setup();
    await loaded();

    await user.click(
      screen.getByRole('checkbox', { name: 'Enable sign-in with OAuth' })
    );

    expect(screen.getByText(/The MCP endpoint is off/)).toBeVisible();
  });

  it('warns about a reverse proxy that is not declared, while OAuth is on', async () => {
    setup({ ...base, UndeclaredProxy: true });
    const user = userEvent.setup();
    await loaded();

    expect(screen.queryByText(/--trusted-proxies/)).not.toBeInTheDocument();
    await user.click(
      screen.getByRole('checkbox', { name: 'Enable sign-in with OAuth' })
    );
    expect(screen.getByText(/--trusted-proxies/)).toBeVisible();
  });

  it('lists every user’s connected applications', async () => {
    setup(base);

    expect(
      await screen.findByText('Applications connected to the MCP endpoint')
    ).toBeVisible();
  });
});
