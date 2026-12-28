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
            {
              id: 2,
              timestamp: 1766824801,
              username: 'bob',
              context: 'production',
              action: 'POST /stacks/2/stop',
              status: 200,
              channel: 'mcp',
              tool: 'StackStop',
              origin: '192.0.2.1',
            },
            {
              id: 3,
              timestamp: 1766824802,
              username: 'carol',
              context: 'staging',
              action: 'Redeploy stack 3 (web)',
              status: 200,
              channel: 'gitops',
              origin: '',
            },
          ],
          totalCount: 3,
        })
      )
    );

    const Wrapped = withTestQueryProvider(
      withUserProvider(withTestRouter(ActivityLogsView))
    );
    render(<Wrapped />);

    expect(await screen.findByText('alice')).toBeVisible();
    expect(screen.getAllByText('production')).toHaveLength(2);
    expect(screen.getByText('POST /stacks/1/stop')).toBeVisible();
    expect(screen.getByText('{"Prune":true}')).toBeVisible();
    expect(screen.getByText('API key (ci)')).toBeVisible();
    expect(screen.getByText('MCP (StackStop)')).toBeVisible();
    expect(screen.getByText('GitOps')).toBeVisible();
  });
});
