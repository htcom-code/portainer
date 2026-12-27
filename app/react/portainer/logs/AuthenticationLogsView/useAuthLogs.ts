import { useQuery } from '@tanstack/react-query';

import axios, { parseAxiosError } from '@/portainer/services/axios/axios';
import { withError } from '@/react-tools/react-query';

import { ActivityType, AuthLog, AuthMethodType } from './types';

export interface AuthLogsQuery {
  offset: number;
  limit: number;
  sortBy?: string;
  sortDesc?: boolean;
  keyword: string;
  after?: number;
  before?: number;
  contexts: Array<AuthMethodType>;
  types: Array<ActivityType>;
}

interface AuthLogsResponse {
  logs: Array<AuthLog>;
  totalCount: number;
}

export function useAuthLogs(query: AuthLogsQuery) {
  return useQuery({
    queryKey: ['authLogs', query] as const,
    queryFn: () => fetchAuthLogs(query),
    keepPreviousData: true,
    ...withError('Failed loading authentication logs'),
  });
}

async function fetchAuthLogs(query: AuthLogsQuery) {
  try {
    const { data } = await axios.get<AuthLogsResponse>(
      '/useractivity/authlogs',
      { params: query }
    );
    return data;
  } catch (err) {
    throw parseAxiosError(err, 'Failed loading authentication logs');
  }
}
