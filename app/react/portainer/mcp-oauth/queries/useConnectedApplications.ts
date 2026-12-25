import { useQuery } from '@tanstack/react-query';

import axios, { parseAxiosError } from '@/portainer/services/axios/axios';

import { ConnectedApplication } from '../types';

import { queryKeys } from './query-keys';

/** The applications connected by the signed-in user, or by every user (administrators only) */
export function useConnectedApplications({ all = false } = {}) {
  return useQuery({
    queryKey: queryKeys.applications(all),
    queryFn: () => getConnectedApplications(all),
  });
}

async function getConnectedApplications(all: boolean) {
  try {
    const { data } = await axios.get<ConnectedApplication[]>('/oauth/grants', {
      params: all ? { all: true } : undefined,
    });
    return data;
  } catch (e) {
    throw parseAxiosError(e, 'Unable to get the connected applications');
  }
}
