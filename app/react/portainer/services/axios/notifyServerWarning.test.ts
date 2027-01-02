import { HttpResponse } from 'msw';

import { http, server } from '@/setup-tests/server';
import { notifyWarning } from '@/portainer/services/notifications';

import axios from './axios';

vi.mock('@/portainer/services/notifications', () => ({
  notifyWarning: vi.fn(),
}));

describe('notifyServerWarning', () => {
  it('shows the warning of a response', async () => {
    server.use(
      http.post('/api/stacks', () =>
        HttpResponse.json(
          {},
          { headers: { 'X-Portainer-Warning': 'nginx%20is%20100%25%20new' } }
        )
      )
    );

    await axios.post('/stacks');

    expect(notifyWarning).toHaveBeenCalledWith('Warning', 'nginx is 100% new');
  });

  it('is silent without one', async () => {
    vi.mocked(notifyWarning).mockClear();
    server.use(http.post('/api/stacks', () => HttpResponse.json({})));

    await axios.post('/stacks');

    expect(notifyWarning).not.toHaveBeenCalled();
  });
});
