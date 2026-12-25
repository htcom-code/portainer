import { http, HttpResponse } from 'msw';
import { render, screen, waitFor } from '@testing-library/react';

import { server } from '@/setup-tests/server';
import { UserViewModel } from '@/portainer/models/user';
import { withUserProvider } from '@/react/test-utils/withUserProvider';
import { withTestQueryProvider } from '@/react/test-utils/withTestQuery';

import { McpConnectionExample, buildMcpExamples } from './McpConnectionExample';

function renderExample(oauthEnabled: boolean | undefined) {
  let asked = 0;

  server.use(
    http.get('/api/settings/public', () => {
      asked += 1;

      return HttpResponse.json({ MCPOAuthEnabled: oauthEnabled });
    })
  );

  // A standard user: the public URL is not readable, the address of the page is used
  const user = new UserViewModel({ Username: 'alice', Id: 2, Role: 2 });
  const Wrapped = withTestQueryProvider(
    withUserProvider(McpConnectionExample, user)
  );

  render(<Wrapped />);

  return () => asked;
}

describe('McpConnectionExample with OAuth', () => {
  it('builds the command without a key', () => {
    expect(
      buildMcpExamples('https://gateway.example.com/portainer/api/mcp', 'x')
        .claudeCodeOAuth
    ).toBe(
      'claude mcp add --transport http portainer https://gateway.example.com/portainer/api/mcp'
    );
  });

  it('shows the variant without a key when OAuth sign-in is on', async () => {
    renderExample(true);

    const variant = await screen.findByTestId('mcp-connection-example-oauth');
    expect(variant).toHaveTextContent(
      /claude mcp add --transport http portainer \S+\/api\/mcp$/
    );
    expect(variant).not.toHaveTextContent('X-API-KEY');
    // The variant with a key stays
    expect(screen.getAllByText(/X-API-KEY/).length).toBeGreaterThan(0);
  });

  it.each([[false], [undefined]])(
    'does not show it when OAuth sign-in is %s',
    async (enabled) => {
      const asked = renderExample(enabled);

      await waitFor(() => expect(asked()).toBe(1));
      expect(
        screen.queryByTestId('mcp-connection-example-oauth')
      ).not.toBeInTheDocument();
      expect(screen.getAllByText(/X-API-KEY/).length).toBeGreaterThan(0);
    }
  );
});
