import { render, screen } from '@testing-library/react';
import { HttpResponse } from 'msw';

import { http, server } from '@/setup-tests/server';
import { withTestQueryProvider } from '@/react/test-utils/withTestQuery';
import { withTestRouter } from '@/react/test-utils/withRouter';
import { withUserProvider } from '@/react/test-utils/withUserProvider';

import { ActivityLogsView } from './ActivityLogsView';

describe('ActivityLogsView', () => {
  it('shows who did what, and through which channel', async () => {
    server.use(
      http.get('/api/useractivity/logs', () =>
        HttpResponse.json({
          logs: [
            {
              id: 1,
              timestamp: 1766824800,
              username: 'alice',
              context: 'production',
              action: 'POST /stacks/1/stop',
              values: '{"Prune":true}',
              status: 200,
              channel: 'api',
              apiKeyName: 'ci',
              origin: '192.0.2.1',
            },
          ],
          totalCount: 1,
        })
      )
    );

    const Wrapped = withTestQueryProvider(
      withUserProvider(withTestRouter(ActivityLogsView))
    );
    render(<Wrapped />);

    expect(await screen.findByText('alice')).toBeVisible();
    expect(screen.getByText('production')).toBeVisible();
    expect(screen.getByText('POST /stacks/1/stop')).toBeVisible();
    expect(screen.getByText('{"Prune":true}')).toBeVisible();
    expect(screen.getByText('API key (ci)')).toBeVisible();
  });
});
