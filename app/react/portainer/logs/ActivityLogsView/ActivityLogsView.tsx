import { useState } from 'react';

import { PageHeader } from '@@/PageHeader';
import { useTableStateWithoutStorage } from '@@/datatables/useTableState';

import { ActivityLogsTable } from './ActivityLogsTable';
import { useActivityLogs, getSortType } from './useActivityLogs';
import { useExportMutation } from './useExportMutation';
import { FilterBar } from './FilterBar';

export function ActivityLogsView() {
  const exportMutation = useExportMutation('/useractivity/logs.csv');
  const [range, setRange] = useState<
    { start: Date; end: Date | null } | undefined
  >(undefined);
  const [page, setPage] = useState(0);
  const tableState = useTableStateWithoutStorage('Timestamp', true);
  const offset = page * tableState.pageSize;

  const query = {
    offset,
    limit: tableState.pageSize,
    sortBy: getSortType(tableState.sortBy?.id),
    sortDesc: tableState.sortBy?.desc,
    keyword: tableState.search,
    ...(range
      ? {
          after: seconds(range?.start?.valueOf()),
          before: seconds(range?.end?.valueOf()),
        }
      : undefined),
  };

  const logsQuery = useActivityLogs(query);

  return (
    <>
      <PageHeader
        title="User activity logs"
        breadcrumbs="User activity logs"
        reload
      />

      <div className="row">
        <div className="col-sm-12">
          <FilterBar
            value={range}
            onChange={fromFirstPage(setRange)}
            onExport={handleExport}
            retentionText="The application settings define for how long user activity logs are kept."
            data-cy="activity-logs-export-csv-button"
          />
        </div>
      </div>

      <ActivityLogsTable
        sort={tableState.sortBy}
        onChangeSort={(value) =>
          tableState.setSortBy(value?.id, value?.desc || false)
        }
        limit={tableState.pageSize}
        onChangeLimit={fromFirstPage(tableState.setPageSize)}
        keyword={tableState.search}
        onChangeKeyword={fromFirstPage(tableState.setSearch)}
        currentPage={page}
        onChangePage={setPage}
        totalItems={logsQuery.data?.totalCount || 0}
        dataset={logsQuery.data?.logs}
      />
    </>
  );

  function handleExport() {
    exportMutation.mutate({ ...query, offset: 0 });
  }

  // The current page may not exist in a different selection
  function fromFirstPage<T>(onChange: (value: T) => void) {
    return (value: T) => {
      setPage(0);
      onChange(value);
    };
  }
}

function seconds(ms?: number) {
  if (!ms) {
    return undefined;
  }

  return Math.floor(ms / 1000);
}
