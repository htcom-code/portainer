import { createColumnHelper } from '@tanstack/react-table';
import { History } from 'lucide-react';

import { isoDateFromTimestamp } from '@/portainer/filters/filters';

import { Datatable } from '@@/datatables';

import { ActivityChannel, ActivityLog } from './types';
import { getSortType } from './useActivityLogs';

const columnHelper = createColumnHelper<ActivityLog>();

const columns = [
  columnHelper.accessor('timestamp', {
    id: 'Timestamp',
    header: 'Time',
    cell: ({ getValue }) => {
      const value = getValue();
      return value ? isoDateFromTimestamp(value) : '';
    },
  }),
  columnHelper.accessor('username', {
    id: 'Username',
    header: 'User',
  }),
  columnHelper.accessor('context', {
    id: 'Context',
    header: 'Environment',
  }),
  columnHelper.accessor('action', {
    id: 'Action',
    header: 'Action',
    cell: ({ getValue, row }) => (
      <>
        {getValue()}
        {row.original.values && (
          <div className="text-muted small break-all">
            {row.original.values}
          </div>
        )}
      </>
    ),
  }),
  columnHelper.accessor('status', {
    id: 'Status',
    header: 'Status',
  }),
  columnHelper.accessor(getSource, {
    id: 'Source',
    header: 'Source',
  }),
  columnHelper.accessor('origin', {
    id: 'Origin',
    header: 'Origin',
  }),
];

export function ActivityLogsTable({
  dataset,
  currentPage,
  keyword,
  limit,
  onChangeKeyword,
  onChangeLimit,
  onChangePage,
  onChangeSort,
  sort,
  totalItems,
}: {
  keyword: string;
  onChangeKeyword(keyword: string): void;
  sort: { id: string; desc: boolean } | undefined;
  onChangeSort(sort: { id: string; desc: boolean } | undefined): void;
  limit: number;
  onChangeLimit(limit: number): void;
  currentPage: number;
  onChangePage(page: number): void;
  totalItems: number;
  dataset?: Array<ActivityLog>;
}) {
  return (
    <Datatable<ActivityLog>
      title="Activity logs"
      titleIcon={History}
      columns={columns}
      dataset={dataset || []}
      isLoading={!dataset}
      settingsManager={{
        pageSize: limit,
        search: keyword,
        setPageSize: onChangeLimit,
        setSearch: onChangeKeyword,
        setSortBy: (id, desc) =>
          onChangeSort({ id: getSortType(id) || 'Timestamp', desc }),
        sortBy: sort
          ? {
              id: sort.id,
              desc: sort.desc,
            }
          : undefined,
      }}
      page={currentPage}
      onPageChange={onChangePage}
      isServerSidePagination
      totalCount={totalItems}
      disableSelect
      getRowId={(row) => String(row.id)}
      data-cy="activity-logs-datatable"
    />
  );
}

const channelLabels: Record<ActivityChannel, string> = {
  ui: 'UI',
  api: 'API key',
  mcp: 'MCP',
  webhook: 'Webhook',
  kubeconfig: 'Kubeconfig',
  gitops: 'GitOps',
};

function getSource({ channel, apiKeyName, tool }: ActivityLog) {
  const label = channelLabels[channel] || channel;

  const details = [apiKeyName, tool].filter(Boolean).join(', ');

  return details ? `${label} (${details})` : label;
}
