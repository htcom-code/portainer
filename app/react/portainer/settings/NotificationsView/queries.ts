import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import axios, { parseAxiosError } from '@/portainer/services/axios/axios';
import { withError } from '@/react-tools/react-query';

import {
  Delivery,
  EmailSettings,
  NotificationSettings,
  NotificationSettingsResponse,
  TestResult,
  WebhookSettings,
} from './types';

const queryKeys = {
  settings: () => ['notifications', 'settings'] as const,
  deliveries: () => ['notifications', 'deliveries'] as const,
};

export function useNotificationSettings() {
  return useQuery(
    queryKeys.settings(),
    () =>
      request(
        () =>
          axios.get<NotificationSettingsResponse>('/notifications/settings'),
        'Unable to retrieve the notification settings'
      ),
    {
      // The form would lose what is entered
      refetchOnWindowFocus: false,
      ...withError('Unable to retrieve the notification settings'),
    }
  );
}

export function useUpdateNotificationSettings() {
  const queryClient = useQueryClient();

  return useMutation(
    (settings: NotificationSettings) =>
      request(
        () => axios.put<void>('/notifications/settings', settings),
        'Unable to save the notification settings'
      ),
    {
      onSuccess: () => queryClient.invalidateQueries(queryKeys.settings()),
      ...withError('Unable to save the notification settings'),
    }
  );
}

export function useTestEmail() {
  return useMutation(
    (email: EmailSettings) =>
      request(
        () => axios.post<TestResult>('/notifications/email/test', email),
        'Unable to send the test e-mail'
      ),
    withError('Unable to send the test e-mail')
  );
}

export function useTestWebhook() {
  return useMutation(
    (webhook: WebhookSettings) =>
      request(
        () => axios.post<TestResult>('/notifications/webhooks/test', webhook),
        'Unable to call the webhook'
      ),
    withError('Unable to call the webhook')
  );
}

/** Reads the secret of a saved webhook, or replaces it. */
export function useWebhookSecret(id: string) {
  return useMutation(
    ({ renew }: { renew: boolean }) =>
      request(
        () =>
          axios.request<{ secret: string }>({
            url: `/notifications/webhooks/${id}/secret`,
            method: renew ? 'POST' : 'GET',
          }),
        'Unable to retrieve the secret of the webhook'
      ),
    {
      // Not to be kept longer than the page shows it
      cacheTime: 0,
      ...withError('Unable to retrieve the secret of the webhook'),
    }
  );
}

export function useDeliveries() {
  return useQuery(
    queryKeys.deliveries(),
    () =>
      request(
        () => axios.get<Delivery[]>('/notifications/deliveries'),
        'Unable to retrieve the deliveries'
      ),
    {
      refetchInterval: 15 * 1000,
      ...withError('Unable to retrieve the deliveries'),
    }
  );
}

export function useRetryDelivery() {
  const queryClient = useQueryClient();

  return useMutation(
    (id: number) =>
      request(
        () => axios.post<void>(`/notifications/deliveries/${id}/retry`),
        'Unable to send the delivery again'
      ),
    {
      onSettled: () => queryClient.invalidateQueries(queryKeys.deliveries()),
      ...withError('Unable to send the delivery again'),
    }
  );
}

async function request<T>(send: () => Promise<{ data: T }>, message: string) {
  try {
    const { data } = await send();

    return data;
  } catch (e) {
    throw parseAxiosError(e as Error, message);
  }
}
