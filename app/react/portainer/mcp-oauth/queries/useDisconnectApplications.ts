import { useMutation, useQueryClient } from '@tanstack/react-query';

import { withError, withInvalidate } from '@/react-tools/react-query';
import { promiseSequence } from '@/portainer/helpers/promise-utils';
import axios, { parseAxiosError } from '@/portainer/services/axios/axios';

import { ConnectedApplication } from '../types';

import { queryKeys } from './query-keys';

export function useDisconnectApplications() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (ids: Array<ConnectedApplication['Id']>) =>
      promiseSequence(ids.map((id) => () => disconnectApplication(id))),
    ...withError('Failed to disconnect the application'),
    ...withInvalidate(queryClient, [queryKeys.base()]),
  });
}

async function disconnectApplication(id: ConnectedApplication['Id']) {
  try {
    await axios.delete(`/oauth/grants/${id}`);
  } catch (e) {
    throw parseAxiosError(e, 'Unable to disconnect the application');
  }
}
