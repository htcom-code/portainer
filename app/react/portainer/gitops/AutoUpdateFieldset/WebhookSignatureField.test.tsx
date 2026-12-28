import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { HttpResponse } from 'msw';
import { vi } from 'vitest';

import { http, server } from '@/setup-tests/server';
import { withTestQueryProvider } from '@/react/test-utils/withTestQuery';

import { WebhookSignatureField } from './WebhookSignatureField';

const Wrapped = withTestQueryProvider(WebhookSignatureField);

test('gets the secret only when asked', async () => {
  let calls = 0;
  server.use(
    http.get('/api/stacks/:id/webhook_secret', () => {
      calls += 1;
      return HttpResponse.json({ secret: 'the-secret' });
    })
  );

  render(<Wrapped checked onChange={vi.fn()} stackId={1} />);
  expect(calls).toBe(0);

  await userEvent.click(screen.getByRole('button', { name: /show secret/i }));

  expect(await screen.findByText('the-secret')).toBeVisible();
});

test('has no secret before the webhook is saved', () => {
  render(<Wrapped checked onChange={vi.fn()} />);

  expect(screen.queryByRole('button', { name: /show secret/i })).toBeNull();
  expect(screen.getByText(/save the settings/i)).toBeVisible();
});
