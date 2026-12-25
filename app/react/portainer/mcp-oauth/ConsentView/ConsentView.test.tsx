import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { vi } from 'vitest';

import { server } from '@/setup-tests/server';
import { withTestQueryProvider } from '@/react/test-utils/withTestQuery';

import { ConsentRequest } from '../types';

import { ConsentView } from './ConsentView';
import { leaveTo } from './leave';

const params = vi.hoisted(() => ({ request: 'sealed-request' }));

vi.mock('@uirouter/react', async (importOriginal: () => Promise<object>) => ({
  ...(await importOriginal()),
  useCurrentStateAndParams: () => ({ params }),
}));

vi.mock('./leave', () => ({ leaveTo: vi.fn() }));

const consent: ConsentRequest = {
  ClientID: 'https://claude.ai/oauth/claude-code-client-metadata',
  ClientName: 'Claude Code',
  ClientKind: 'document',
  RedirectHost: 'localhost:43123',
  LoopbackOnly: true,
  WriteRequested: true,
  WriteAvailable: true,
  Resource: 'https://gateway.example.com/portainer/api/mcp',
  ExpiresAt: 1_800_000_000,
  Username: 'alice',
};

function renderView(overrides: Partial<ConsentRequest> = {}) {
  const decisions: unknown[] = [];
  let reads = 0;

  server.use(
    http.get('/api/oauth/consent', ({ request }) => {
      reads += 1;

      if (
        new URL(request.url).searchParams.get('request') !== 'sealed-request'
      ) {
        return HttpResponse.json({ message: 'invalid' }, { status: 400 });
      }

      return HttpResponse.json({ ...consent, ...overrides });
    }),
    http.post('/api/oauth/consent', async ({ request }) => {
      decisions.push(await request.json());

      return HttpResponse.json({
        RedirectURL: 'http://localhost:43123/callback?code=abc&iss=x',
      });
    })
  );

  const Wrapped = withTestQueryProvider(ConsentView);
  render(<Wrapped />);

  return { decisions, reads: () => reads };
}

describe('ConsentView', () => {
  beforeEach(() => {
    params.request = 'sealed-request';
    vi.mocked(leaveTo).mockClear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows who asks, as whom, and where the browser goes next', async () => {
    renderView();

    expect(await screen.findByText('Claude Code')).toBeVisible();
    expect(screen.getByText('alice')).toBeVisible();
    expect(screen.getByText('localhost:43123')).toBeVisible();
    expect(
      screen.getByText('https://claude.ai/oauth/claude-code-client-metadata')
    ).toBeVisible();
    expect(
      screen.getByText('https://gateway.example.com/portainer/api/mcp')
    ).toBeVisible();
    expect(
      screen.getByText(/describes itself in a document at this address/)
    ).toBeVisible();
    expect(screen.getByText('An application on this computer')).toBeVisible();
  });

  it('does not warn about this computer for a hosted application', async () => {
    renderView({
      LoopbackOnly: false,
      RedirectHost: 'claude.ai',
      ClientKind: 'registered',
    });

    expect(await screen.findByText('claude.ai')).toBeVisible();
    expect(
      screen.queryByText('An application on this computer')
    ).not.toBeInTheDocument();
    expect(screen.getByText(/Registered by an administrator/)).toBeVisible();
  });

  it('leaves changes unticked and connects read-only by default', async () => {
    const user = userEvent.setup();
    const { decisions } = renderView();

    const write = await screen.findByRole('checkbox');
    expect(write).not.toBeChecked();
    expect(write).toBeEnabled();

    await user.click(screen.getByRole('button', { name: 'Connect' }));

    await waitFor(() =>
      expect(leaveTo).toHaveBeenCalledWith(
        'http://localhost:43123/callback?code=abc&iss=x'
      )
    );
    expect(decisions).toEqual([
      { Request: 'sealed-request', Approve: true, Write: false },
    ]);
  });

  it('allows changes only when the box is ticked', async () => {
    const user = userEvent.setup();
    const { decisions } = renderView();

    await user.click(await screen.findByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Connect' }));

    await waitFor(() => expect(leaveTo).toHaveBeenCalled());
    expect(decisions).toEqual([
      { Request: 'sealed-request', Approve: true, Write: true },
    ]);
  });

  it.each([
    [
      'the application did not ask',
      { WriteRequested: false },
      /did not ask to make changes/,
    ],
    [
      'the settings do not allow it',
      { WriteAvailable: false },
      /switched off in the settings/,
    ],
  ])('cannot allow changes when %s', async (_, overrides, hint) => {
    const user = userEvent.setup();
    const { decisions } = renderView(overrides);

    const write = await screen.findByRole('checkbox');
    expect(write).toBeDisabled();
    expect(screen.getByText(hint)).toBeVisible();

    await user.click(screen.getByRole('button', { name: 'Connect' }));

    await waitFor(() => expect(leaveTo).toHaveBeenCalled());
    expect(decisions).toEqual([
      { Request: 'sealed-request', Approve: true, Write: false },
    ]);
  });

  it('never sends write with a refusal, and answers once', async () => {
    const user = userEvent.setup();
    const { decisions } = renderView();

    await user.click(await screen.findByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Refuse' }));

    await waitFor(() => expect(leaveTo).toHaveBeenCalledTimes(1));
    expect(decisions).toEqual([
      { Request: 'sealed-request', Approve: false, Write: false },
    ]);

    // Both buttons are spent once an answer was accepted
    expect(screen.getByRole('button', { name: 'Connect' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Refuse' })).toBeDisabled();
  });

  it('reads the request once', async () => {
    const { reads } = renderView();

    await screen.findByText('Claude Code');
    window.dispatchEvent(new Event('focus'));

    expect(reads()).toBe(1);
  });

  it('explains a request that cannot be used, without buttons', async () => {
    // The failed read is reported on the console by the query client
    vi.spyOn(console, 'error').mockImplementation(() => {});
    params.request = 'tampered';
    renderView();

    expect(
      await screen.findByText('This request cannot be used')
    ).toBeVisible();
    expect(
      screen.queryByRole('button', { name: 'Connect' })
    ).not.toBeInTheDocument();
  });

  it('asks for nothing without a request', async () => {
    params.request = '';
    const { reads } = renderView();

    expect(
      await screen.findByText('This request cannot be used')
    ).toBeVisible();
    expect(reads()).toBe(0);
  });

  it('says so when the answer is refused by the server', async () => {
    const user = userEvent.setup();
    renderView();

    await screen.findByText('Claude Code');

    vi.spyOn(console, 'error').mockImplementation(() => {});
    server.use(
      http.post('/api/oauth/consent', () =>
        HttpResponse.json({ message: 'invalid' }, { status: 400 })
      )
    );

    await user.click(screen.getByRole('button', { name: 'Connect' }));

    expect(
      await screen.findByText('The answer could not be recorded')
    ).toBeVisible();
    expect(leaveTo).not.toHaveBeenCalled();
  });
});
