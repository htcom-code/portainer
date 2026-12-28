import { http, HttpResponse } from 'msw';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { server } from '@/setup-tests/server';
import { withTestQueryProvider } from '@/react/test-utils/withTestQuery';

import { BackupS3Form } from './BackupS3Form';
import { BackupS3Response } from './types';

const emptySettings: BackupS3Response = {
  cronRule: '',
  accessKeyID: '',
  region: '',
  bucketName: '',
  prefix: '',
  s3CompatibleHost: '',
  retention: 14,
  hasSecretAccessKey: false,
  hasPassword: false,
};

function renderForm(settings: Partial<BackupS3Response> = {}, status = {}) {
  const saved = vi.fn();
  server.use(
    http.get('/api/backup/s3/settings', () =>
      HttpResponse.json({ ...emptySettings, ...settings })
    ),
    http.get('/api/backup/s3/status', () =>
      HttpResponse.json({ Failed: false, TimestampUTC: '', ...status })
    ),
    http.post('/api/backup/s3/settings', async ({ request }) => {
      saved(await request.json());
      return new HttpResponse(null, { status: 204 });
    })
  );

  const Wrapped = withTestQueryProvider(BackupS3Form);
  render(<Wrapped />);

  return { saved };
}

test('requires the secrets as long as none are saved', async () => {
  renderForm({ accessKeyID: 'key', bucketName: 'backups' });

  const button = await screen.findByRole('button', {
    name: 'Save backup settings',
  });
  await waitFor(() => expect(button).toBeDisabled());
});

test('sends empty secrets to keep the saved ones', async () => {
  const user = userEvent.setup();
  const { saved } = renderForm({
    accessKeyID: 'key',
    bucketName: 'backups',
    hasSecretAccessKey: true,
    hasPassword: true,
  });

  await user.type(await screen.findByLabelText('Folder'), 'portainer');
  const button = screen.getByRole('button', { name: 'Save backup settings' });
  await waitFor(() => expect(button).toBeEnabled());
  await user.click(button);

  await waitFor(() =>
    expect(saved).toHaveBeenCalledWith({
      cronRule: '',
      accessKeyID: 'key',
      secretAccessKey: '',
      region: '',
      bucketName: 'backups',
      prefix: 'portainer',
      password: '',
      s3CompatibleHost: '',
      retention: 14,
    })
  );
});

test('shows why the last backup failed', async () => {
  renderForm(
    {},
    {
      Failed: true,
      TimestampUTC: '2026-01-31T02:00:00Z',
      Error: 'the bucket does not exist',
    }
  );

  await expect(
    screen.findByText('the bucket does not exist')
  ).resolves.toBeVisible();
});
