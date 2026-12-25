import { useQuery } from '@tanstack/react-query';

import axios, { parseAxiosError } from '@/portainer/services/axios/axios';

import { ConsentRequest } from '../types';

import { queryKeys } from './query-keys';

/**
 * Reads the authorization request named in the address of the consent page. The request belongs to the
 * signed-in user from the first read on, so it is read once: no retry, no refetch.
 */
export function useConsentRequest(request: string) {
  return useQuery({
    queryKey: queryKeys.consent(request),
    queryFn: () => getConsentRequest(request),
    enabled: request !== '',
    retry: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    staleTime: Infinity,
  });
}

async function getConsentRequest(request: string) {
  try {
    const { data } = await axios.get<ConsentRequest>('/oauth/consent', {
      params: { request },
    });
    return data;
  } catch (e) {
    throw parseAxiosError(e, 'Unable to read the authorization request');
  }
}
