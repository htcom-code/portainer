import { http, HttpResponse } from 'msw';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { server } from '@/setup-tests/server';
import { withTestQueryProvider } from '@/react/test-utils/withTestQuery';
import { withTestRouter } from '@/react/test-utils/withRouter';
import { withUserProvider } from '@/react/test-utils/withUserProvider';

import { NotificationSettingsView } from './NotificationSettingsView';
import { Delivery, NotificationSettingsResponse, TestResult } from './types';

const stored: NotificationSettingsResponse = {
  email: {
    enabled: false,
    host: 'smtp.example.com',
    port: 587,
    security: 'starttls',
    username: 'user',
    fromName: 'Portainer',
    fromAddress: 'portainer@example.com',
    recipients: ['a@example.com'],
    events: ['backup.failed'],
  },
  webhooks: [
    {
      id: 'w1',
      name: 'ops',
      enabled: true,
      url: 'https://hooks.example.com/portainer',
      format: 'reference',
      events: ['environment.down'],
    },
  ],
  failedSignIns: { count: 10, minutes: 5 },
  hasEmailPassword: true,
};

function renderView({
  testResult = { ok: true, milliseconds: 100 },
  deliveries = [],
}: { testResult?: TestResult; deliveries?: Delivery[] } = {}) {
  const saved = vi.fn();
  const tested = vi.fn();
  const retried = vi.fn();

  server.use(
    http.get('/api/settings', () => HttpResponse.json({ PublicURL: '' })),
    http.get('/api/notifications/settings', () => HttpResponse.json(stored)),
    http.put('/api/notifications/settings', async ({ request }) => {
      saved(await request.json());
      return new HttpResponse(null, { status: 204 });
    }),
    http.post('/api/notifications/email/test', async ({ request }) => {
      tested(await request.json());
      return HttpResponse.json(testResult);
    }),
    http.get('/api/notifications/webhooks/w1/secret', () =>
      HttpResponse.json({ secret: 'the-secret' })
    ),
    http.get('/api/notifications/deliveries', () =>
      HttpResponse.json(deliveries)
    ),
    http.post('/api/notifications/deliveries/:id/retry', ({ params }) => {
      retried(params.id);
      return new HttpResponse(null, { status: 204 });
    })
  );

  const Wrapped = withTestQueryProvider(
    withUserProvider(withTestRouter(NotificationSettingsView))
  );
  render(<Wrapped />);

  return { saved, tested, retried };
}

test('saves the edited values and keeps the saved password', async () => {
  const user = userEvent.setup();
  const { saved } = renderView();

  const recipients = await screen.findByLabelText('Recipients');
  const save = screen.getByRole('button', {
    name: 'Save notification settings',
  });
  expect(save).toBeDisabled();
  expect(screen.getByLabelText('Password')).toHaveValue('');

  await user.type(recipients, '\nb@example.com, c@example.com');
  await user.click(save);

  await waitFor(() => expect(saved).toHaveBeenCalledTimes(1));
  const body = saved.mock.calls[0][0];
  expect(body.email.recipients).toEqual([
    'a@example.com',
    'b@example.com',
    'c@example.com',
  ]);
  expect(body.email.password).toBeUndefined();
  expect(body.webhooks).toEqual(stored.webhooks);
});

test('changes the port with the kind of security', async () => {
  const user = userEvent.setup();
  renderView();

  await user.selectOptions(await screen.findByLabelText('Security'), 'ssl');

  expect(screen.getByLabelText('Port')).toHaveValue(465);
});

test('tests the values that are not saved and shows the step that failed', async () => {
  const user = userEvent.setup();
  const { saved, tested } = renderView({
    testResult: {
      ok: false,
      step: 'auth',
      error: '535 wrong credentials',
      milliseconds: 100,
    },
  });

  await user.type(await screen.findByLabelText('Password'), 'new');
  await user.click(screen.getByRole('button', { name: 'Send a test e-mail' }));

  const alert = await screen.findByRole('alert');
  expect(alert).toHaveTextContent('Sign-in failed');
  expect(alert).toHaveTextContent('535 wrong credentials');
  expect(tested.mock.calls[0][0].password).toBe('new');
  expect(saved).not.toHaveBeenCalled();
});

test('adds and removes webhooks', async () => {
  const user = userEvent.setup();
  const { saved } = renderView();

  await user.click(await screen.findByRole('button', { name: 'Add webhook' }));
  const added = screen.getByRole('region', { name: 'New webhook' });
  expect(
    within(added).getByText('Created when the webhook is saved.')
  ).toBeVisible();
  await user.type(within(added).getByLabelText(/Address/), 'https://a.test');
  await user.click(within(added).getByLabelText('Backup to S3 failed'));
  await user.type(within(added).getByLabelText(/Name/), 'chat');

  const existing = screen.getByRole('region', { name: 'ops' });
  await user.click(within(existing).getByRole('button', { name: 'Remove' }));
  await user.click(
    screen.getByRole('button', { name: 'Save notification settings' })
  );

  await waitFor(() => expect(saved).toHaveBeenCalledTimes(1));
  expect(saved.mock.calls[0][0].webhooks).toEqual([
    {
      id: '',
      name: 'chat',
      enabled: true,
      url: 'https://a.test',
      format: 'reference',
      events: ['backup.failed'],
    },
  ]);
});

test('shows the secret of a webhook on request only', async () => {
  const user = userEvent.setup();
  renderView();

  const show = await screen.findByRole('button', { name: 'Show secret' });
  expect(screen.queryByText('the-secret')).not.toBeInTheDocument();

  await user.click(show);

  expect(await screen.findByText('the-secret')).toBeVisible();
  expect(
    screen.getByText(/\/api\/notifications\/webhooks\/w1\/events\?after=0/)
  ).toBeVisible();
});

test('lists the deliveries and sends a failed one again', async () => {
  const user = userEvent.setup();
  const delivery: Delivery = {
    id: 1,
    eventId: 1,
    eventType: 'backup.failed',
    target: 'w1',
    targetName: 'ops',
    state: 'sent',
    timestamp: 1798800000,
    attempts: 1,
  };
  const { retried } = renderView({
    deliveries: [
      delivery,
      { ...delivery, id: 2, state: 'failed', attempts: 6, error: 'status 500' },
    ],
  });

  expect(await screen.findByText('status 500')).toBeVisible();
  const retry = screen.getAllByRole('button', { name: 'Send again' });
  expect(retry).toHaveLength(1);
  await user.click(retry[0]);

  await waitFor(() => expect(retried).toHaveBeenCalledWith('2'));
});
