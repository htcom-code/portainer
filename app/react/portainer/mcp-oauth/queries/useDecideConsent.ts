import { useMutation } from '@tanstack/react-query';

import axios, { parseAxiosError } from '@/portainer/services/axios/axios';

import { ConsentDecision } from '../types';

/** Sends the user's decision; the answer is the address the browser continues at */
export function useDecideConsent() {
  return useMutation({
    mutationFn: decideConsent,
  });
}

async function decideConsent({ request, approve, write }: ConsentDecision) {
  try {
    const { data } = await axios.post<{ RedirectURL: string }>(
      '/oauth/consent',
      { Request: request, Approve: approve, Write: write }
    );
    return data.RedirectURL;
  } catch (e) {
    throw parseAxiosError(e, 'Unable to record the decision');
  }
}
