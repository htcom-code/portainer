import { createColumnHelper } from '@tanstack/react-table';

import { isoDateFromTimestamp } from '@/portainer/filters/filters';

import { AccessToken } from '../../access-tokens/types';

const columnHelper = createColumnHelper<AccessToken>();

export const columns = [
  columnHelper.accessor('description', {
    header: 'Description',
  }),
  columnHelper.accessor('prefix', {
    header: 'Prefix',
  }),
  columnHelper.accessor('dateCreated', {
    header: 'Created',
    cell: ({ getValue }) => isoDateFromTimestamp(getValue()),
  }),
  columnHelper.accessor('lastUsed', {
    header: 'Last Used',
    cell: ({ getValue }) =>
      getValue() ? isoDateFromTimestamp(getValue()) : 'Never',
  }),
  columnHelper.accessor((token) => token.expiresAt || 0, {
    id: 'expiresAt',
    header: 'Expires',
    cell: ({ getValue }) => formatExpiry(getValue()),
  }),
  columnHelper.accessor((token) => (token.readOnly ? 'Read-only' : 'Full'), {
    id: 'access',
    header: 'Access',
  }),
];

export function formatExpiry(expiresAt: number, now: number = Date.now()) {
  if (!expiresAt) {
    return 'Never';
  }

  const date = isoDateFromTimestamp(expiresAt);

  return expiresAt * 1000 <= now ? `Expired (${date})` : date;
}
