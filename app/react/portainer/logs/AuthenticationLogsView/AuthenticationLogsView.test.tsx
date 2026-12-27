import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { HttpResponse } from 'msw';

import { http, server } from '@/setup-tests/server';
import { withTestQueryProvider } from '@/react/test-utils/withTestQuery';
import { withTestRouter } from '@/react/test-utils/withRouter';
import { withUserProvider } from '@/react/test-utils/withUserProvider';

import { AuthenticationLogsView } from './AuthenticationLogsView';
import { ActivityType, AuthMethodType } from './types';

function setup() {
  const requests: Array<URLSearchParams> = [];

  server.use(
    http.get('/api/useractivity/authlogs', ({ request }) => {
      requests.push(new URL(request.url).searchParams);

      return HttpResponse.json({
        logs: [
          {
            id: 2,
            timestamp: 1766824800,
            type: ActivityType.AuthFailure,
            context: AuthMethodType.Internal,
            username: '',
            origin: '192.0.2.2',
          },
          {
            id: 1,
            timestamp: 1766824700,
            type: ActivityType.AuthSuccess,
            context: AuthMethodType.OAuth,
            username: 'alice',
            origin: '192.0.2.1',
          },
        ],
        totalCount: 2,
      });
    })
  );

  const Wrapped = withTestQueryProvider(
    withUserProvider(withTestRouter(AuthenticationLogsView))
  );
  render(<Wrapped />);

  return requests;
}

describe('AuthenticationLogsView', () => {
  it('shows the logs of the server, newest first', async () => {
    const requests = setup();

    expect(await screen.findByText('alice')).toBeVisible();
    expect(screen.getByText('192.0.2.1')).toBeVisible();
    expect(screen.getByText('Unknown user')).toBeVisible();

    expect(requests[0].get('sortBy')).toBe('Timestamp');
    expect(requests[0].get('sortDesc')).toBe('true');
    expect(requests[0].get('offset')).toBe('0');
  });

  it('lets the server filter by result', async () => {
    const user = userEvent.setup();
    const requests = setup();
    await screen.findByText('alice');

    await user.click(screen.getAllByRole('button', { name: 'Filter' })[1]);
    await user.click(
      screen.getByRole('checkbox', { name: 'Authentication failure' })
    );

    await waitFor(() =>
      expect(requests[requests.length - 1].getAll('types[]')).toEqual(['2'])
    );
  });
});
