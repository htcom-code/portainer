import { createColumnHelper } from '@tanstack/react-table';

import { isoDateFromTimestamp } from '@/portainer/filters/filters';

import { ConnectedApplication } from '../types';

const columnHelper = createColumnHelper<ConnectedApplication>();

const user = columnHelper.accessor('Username', {
  header: 'User',
});

const own = [
  columnHelper.accessor('ClientName', {
    header: 'Application',
  }),
  columnHelper.accessor('ClientID', {
    header: 'Identifies itself as',
  }),
  columnHelper.accessor('RedirectHost', {
    header: 'Connected from',
  }),
  columnHelper.accessor((row) => (row.Write ? 'Read and write' : 'Read only'), {
    header: 'Access',
    id: 'access',
  }),
  columnHelper.accessor('CreatedAt', {
    header: 'Connected',
    cell: ({ getValue }) => isoDateFromTimestamp(getValue()),
  }),
  columnHelper.accessor('LastUsedAt', {
    header: 'Last used',
    cell: ({ getValue }) => isoDateFromTimestamp(getValue()),
  }),
  columnHelper.accessor('ExpiresAt', {
    header: 'Ends',
    cell: ({ getValue }) => isoDateFromTimestamp(getValue()),
  }),
];

/** The columns of the user's own list, and of the administrator's list of every user's applications */
export function buildColumns(all: boolean) {
  return all ? [user, ...own] : own;
}
