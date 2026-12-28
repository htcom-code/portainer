import { useMutation, useQueryClient } from '@tanstack/react-query';

import { RegistryId } from '@/react/portainer/registries/types/registry';
import { Webhook } from '@/react/portainer/webhooks/types';
import axios, { parseAxiosError } from '@/portainer/services/axios/axios';
import { withError } from '@/react-tools/react-query';

import { queryKeys } from './query-keys';

export function useUpdateWebhook() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: updateWebhook,
    onSuccess: () => {
      queryClient.invalidateQueries({
        queryKey: queryKeys.base(),
      });
    },
    ...withError('Failed to update webhook'),
  });
}

export async function updateWebhook({
  webhookId,
  registryId = 0,
  resourceId,
}: {
  webhookId: Webhook['Id'];
  registryId?: RegistryId;
  /** container that replaces the one of the webhook */
  resourceId?: string;
}) {
  try {
    const { data } = await axios.put<Webhook>(`/webhooks/${webhookId}`, {
      registryId,
      resourceId,
    });
    return data;
  } catch (err) {
    throw parseAxiosError(err, 'Failed to update webhook');
  }
}
