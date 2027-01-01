import { http, HttpResponse } from 'msw';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { server } from '@/setup-tests/server';
import { UserViewModel } from '@/portainer/models/user';
import { withTestRouter } from '@/react/test-utils/withRouter';
import { withUserProvider } from '@/react/test-utils/withUserProvider';
import { withTestQueryProvider } from '@/react/test-utils/withTestQuery';

import { McpSettingsView } from './McpSettingsView';

const restrictive = {
  EnableMCPServer: false,
  PublicURL: '',
  MCPSettings: {
    AllowWrites: false,
    EnableProxy: false,
    ExposeSecretValues: false,
    DisableGuidance: false,
    Profiles: null,
  },
};

describe('McpSettingsView', () => {
  it('saves without asking when nothing is widened', async () => {
    const saved = setup(restrictive);
    const user = userEvent.setup();

    await user.click(await switchInput('mcp-settings-enabled'));
    await user.click(saveButton());

    await waitFor(() => expect(saved).toHaveLength(1));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(saved[0]).toMatchObject({
      EnableMCPServer: true,
      MCPSettings: { AllowWrites: false, EnableProxy: false },
    });
  });

  it.each([
    ['mcp-settings-allow-writes', /^Writes:/, 'AllowWrites'],
    ['mcp-settings-enable-proxy', /^Proxies:/, 'EnableProxy'],
    [
      'mcp-settings-expose-secret-values',
      /^Secret values:/,
      'ExposeSecretValues',
    ],
  ] as const)(
    'asks before %s is turned on, and saves only when confirmed',
    async (dataCy, text, field) => {
      const saved = setup(restrictive);
      const user = userEvent.setup();

      await user.click(await switchInput(dataCy));
      await user.click(saveButton());

      const dialog = await screen.findByRole('dialog');
      expect(
        within(dialog).getByText('Give MCP clients more access?')
      ).toBeVisible();
      expect(within(dialog).getAllByRole('listitem')).toHaveLength(1);
      expect(within(dialog).getByText(text)).toBeVisible();

      await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));

      await waitFor(() =>
        expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
      );
      expect(saved).toHaveLength(0);
      // The choice is still in the form after a cancel.
      expect(await switchInput(dataCy)).toBeChecked();

      await user.click(saveButton());
      await user.click(
        within(await screen.findByRole('dialog')).getByRole('button', {
          name: 'Turn on',
        })
      );

      await waitFor(() => expect(saved).toHaveLength(1));
      expect(saved[0].MCPSettings[field]).toBe(true);
    }
  );

  it('saves extra tags and limits, and refuses a limit out of range', async () => {
    const saved = setup(restrictive);
    const user = userEvent.setup();

    await switchInput('mcp-settings-enabled');
    await user.type(
      screen.getByLabelText('Extra API tags'),
      'webhooks, custom_templates'
    );

    const timeout = screen.getByLabelText('Time limit (seconds)');
    await user.type(timeout, '9999');
    expect(saveButton()).toBeDisabled();

    await user.clear(timeout);
    await user.type(timeout, '600');
    await user.click(saveButton());

    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0].MCPSettings).toMatchObject({
      ExtraTags: ['webhooks', 'custom_templates'],
      TimeoutSeconds: 600,
      MaxCalls: 0,
    });
  });

  it('names every switch that is being turned on', async () => {
    setup(restrictive);
    const user = userEvent.setup();

    await user.click(await switchInput('mcp-settings-allow-writes'));
    await user.click(await switchInput('mcp-settings-enable-proxy'));
    await user.click(await switchInput('mcp-settings-expose-secret-values'));
    await user.click(saveButton());

    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getAllByRole('listitem')).toHaveLength(3);

    // The dialog lives outside the rendered tree: close it for the next test.
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() =>
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    );
  });

  it('does not ask for a switch that was already on, nor for one turned off', async () => {
    const saved = setup({
      ...restrictive,
      EnableMCPServer: true,
      MCPSettings: { ...restrictive.MCPSettings, AllowWrites: true },
    });
    const user = userEvent.setup();

    const writes = await switchInput('mcp-settings-allow-writes');
    await waitFor(() => expect(writes).toBeChecked());

    await user.click(writes);
    await user.click(saveButton());

    await waitFor(() => expect(saved).toHaveLength(1));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(saved[0].MCPSettings.AllowWrites).toBe(false);
  });

  it('shows the endpoint below the public URL when one is set', async () => {
    setup({
      ...restrictive,
      PublicURL: 'https://gateway.example.com/portainer',
    });

    expect(
      await screen.findByText('https://gateway.example.com/portainer/api/mcp')
    ).toBeVisible();
  });

  it('derives the endpoint from the page when no public URL is set', async () => {
    setup(restrictive);

    expect(
      await screen.findByText(`${window.location.origin}/api/mcp`)
    ).toBeVisible();
    expect(screen.getByText(/no public URL is set/)).toBeVisible();
  });
});

interface SavedSettings {
  EnableMCPServer: boolean;
  MCPSettings: Record<string, unknown>;
}

function setup(settings: typeof restrictive) {
  const saved: SavedSettings[] = [];
  let current = settings;

  server.use(
    http.get('/api/settings', () => HttpResponse.json(current)),
    // The OAuth section below the form lists the connected applications
    http.get('/api/oauth/grants', () => HttpResponse.json([])),
    http.put('/api/settings', async ({ request }) => {
      const body = (await request.json()) as SavedSettings;
      saved.push(body);
      current = { ...current, ...body } as typeof restrictive;

      return HttpResponse.json(current);
    })
  );

  const user = new UserViewModel({ Username: 'admin', Id: 1, Role: 1 });
  const Wrapped = withTestQueryProvider(
    withUserProvider(withTestRouter(McpSettingsView), user)
  );

  render(<Wrapped />);

  return saved;
}

/** The checkbox inside a switch, once the stored settings are loaded. */
async function switchInput(dataCy: string) {
  const label = await screen.findByTestId(dataCy);
  await waitFor(() => expect(saveButton()).toBeInTheDocument());

  return within(label).getByRole('checkbox');
}

function saveButton() {
  return screen.getByRole('button', { name: 'Save MCP settings' });
}
