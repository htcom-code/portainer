import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';

import { server } from '@/setup-tests/server';
import { withTestQueryProvider } from '@/react/test-utils/withTestQuery';
import { withTestRouter } from '@/react/test-utils/withRouter';

import { ConnectedApplication } from '../types';

import { ConnectedApplicationsDatatable } from './ConnectedApplicationsDatatable';

const applications: ConnectedApplication[] = [
  {
    Id: 7,
    UserID: 2,
    Username: 'alice',
    ClientID: 'https://claude.ai/oauth/claude-code-client-metadata',
    ClientName: 'Claude Code',
    RedirectHost: 'localhost:43123',
    Write: false,
    CreatedAt: 1_766_620_800,
    LastUsedAt: 1_766_620_900,
    ExpiresAt: 1_774_396_800,
  },
  {
    Id: 8,
    UserID: 3,
    Username: 'bob',
    ClientID: 'inspector',
    ClientName: 'Inspector',
    RedirectHost: 'tools.example.com',
    Write: true,
    CreatedAt: 1_766_620_700,
    LastUsedAt: 1_766_620_700,
    ExpiresAt: 1_774_396_700,
  },
];

function renderTable(all: boolean, listed: ConnectedApplication[]) {
  const asked: string[] = [];
  const removed: string[] = [];
  let current = listed;

  server.use(
    http.get('/api/oauth/grants', ({ request }) => {
      asked.push(new URL(request.url).search);

      return HttpResponse.json(current);
    }),
    http.delete('/api/oauth/grants/:id', ({ params }) => {
      removed.push(String(params.id));
      current = current.filter((app) => String(app.Id) !== params.id);

      return new HttpResponse(null, { status: 204 });
    })
  );

  const Wrapped = withTestQueryProvider(
    withTestRouter(ConnectedApplicationsDatatable)
  );
  render(<Wrapped all={all} />);

  return { asked, removed };
}

describe('ConnectedApplicationsDatatable', () => {
  it('lists the user’s own applications without the user column', async () => {
    const { asked } = renderTable(false, [applications[0]]);

    expect(await screen.findByText('Claude Code')).toBeVisible();
    expect(screen.getByText('localhost:43123')).toBeVisible();
    expect(screen.getByText('Read only')).toBeVisible();
    expect(screen.queryByText('User')).not.toBeInTheDocument();
    expect(asked).toEqual(['']);
  });

  it('shows nothing on the account page while nothing is connected', async () => {
    const { asked } = renderTable(false, []);

    await waitFor(() => expect(asked).toHaveLength(1));
    expect(
      screen.queryByText('Connected applications')
    ).not.toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });

  it('lists every user’s applications for an administrator', async () => {
    const { asked } = renderTable(true, applications);

    expect(await screen.findByText('Inspector')).toBeVisible();
    expect(screen.getByText('User')).toBeVisible();
    expect(screen.getByText('bob')).toBeVisible();
    expect(screen.getByText('Read and write')).toBeVisible();
    expect(asked).toEqual(['?all=true']);
  });

  it('keeps the administrator’s table when it is empty', async () => {
    renderTable(true, []);

    expect(await screen.findByText('No connected application')).toBeVisible();
  });

  it('disconnects the selected application after confirmation', async () => {
    const user = userEvent.setup();
    const { removed } = renderTable(true, applications);

    await screen.findByText('Inspector');

    const disconnect = screen.getByRole('button', { name: 'Disconnect' });
    expect(disconnect).toBeDisabled();

    const boxes = screen.getAllByRole('checkbox');
    await user.click(boxes[boxes.length - 1]);
    await user.click(disconnect);
    await user.click(await screen.findByRole('button', { name: 'Remove' }));

    await waitFor(() => expect(removed).toEqual(['8']));
    await waitFor(() =>
      expect(screen.queryByText('Inspector')).not.toBeInTheDocument()
    );
    expect(screen.getByText('Claude Code')).toBeVisible();
  });
});
