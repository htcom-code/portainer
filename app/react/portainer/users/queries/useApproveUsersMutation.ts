import { useMutation, useQueryClient } from '@tanstack/react-query';

import axios, { parseAxiosError } from '@/portainer/services/axios/axios';
import { withError, withInvalidate } from '@/react-tools/react-query';
import { processItemsInBatches } from '@/react/common/processItemsInBatches';
import { UserId } from '@/portainer/users/types';
import { buildUrl } from '@/portainer/users/user.service';
import { userQueryKeys } from '@/portainer/users/queries/queryKeys';

/** Lets users that a first sign-in created, and that wait for an administrator, sign in */
export function useApproveUsersMutation() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (ids: UserId[]) => processItemsInBatches(ids, approveUser),
    ...withError('Unable to approve users'),
    ...withInvalidate(queryClient, [userQueryKeys.base()]),
  });
}

async function approveUser(id: UserId) {
  try {
    await axios.put(buildUrl(id), { PendingApproval: false });
  } catch (error) {
    throw parseAxiosError(error);
  }
}
