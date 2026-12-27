import { useState } from 'react';
import { ColumnFiltersState } from '@tanstack/react-table';

import { PageHeader } from '@@/PageHeader';
import { useTableStateWithoutStorage } from '@@/datatables/useTableState';

import { FilterBar } from '../ActivityLogsView/FilterBar';
import { useExportMutation } from '../ActivityLogsView/useExportMutation';

import { AuthenticationLogsTable } from './AuthenticationLogsTable';
import { contextOptions, typeOptions } from './columns';
import { useAuthLogs } from './useAuthLogs';

export function AuthenticationLogsView() {
  const exportMutation = useExportMutation('/useractivity/authlogs.csv');
  const [range, setRange] = useState<
    { start: Date; end: Date | null } | undefined
  >(undefined);
  const [filters, setFilters] = useState<ColumnFiltersState>([]);
  const [page, setPage] = useState(0);
  const tableState = useTableStateWithoutStorage('Timestamp', true);

  const query = {
    offset: page * tableState.pageSize,
    limit: tableState.pageSize,
    sortBy: tableState.sortBy?.id,
    sortDesc: tableState.sortBy?.desc,
    keyword: tableState.search,
    after: seconds(range?.start),
    before: seconds(range?.end),
    contexts: selectedValues(filters, 'Context', contextOptions),
    types: selectedValues(filters, 'Type', typeOptions),
  };

  const logsQuery = useAuthLogs(query);

  return (
    <>
      <PageHeader
        title="User authentication logs"
        breadcrumbs="User authentication logs"
        reload
      />

      <div className="row">
        <div className="col-sm-12">
          <FilterBar
            value={range}
            onChange={fromFirstPage(setRange)}
            onExport={() => exportMutation.mutate({ ...query, offset: 0 })}
            retentionText="The application settings define for how long user authentication logs are kept."
            data-cy="authentication-logs-export-csv-button"
          />
        </div>
      </div>

      <AuthenticationLogsTable
        dataset={logsQuery.data?.logs}
        totalCount={logsQuery.data?.totalCount || 0}
        page={page}
        onChangePage={setPage}
        tableState={{
          ...tableState,
          setSearch: fromFirstPage(tableState.setSearch),
          setPageSize: fromFirstPage(tableState.setPageSize),
        }}
        filters={filters}
        onChangeFilters={fromFirstPage(setFilters)}
      />
    </>
  );

  // The current page may not exist in a different selection
  function fromFirstPage<T>(onChange: (value: T) => void) {
    return (value: T) => {
      setPage(0);
      onChange(value);
    };
  }
}

function seconds(date?: Date | null) {
  return date ? Math.floor(date.valueOf() / 1000) : undefined;
}

function selectedValues<T>(
  filters: ColumnFiltersState,
  columnId: string,
  options: Array<{ value: T; label: string }>
) {
  const selected = filters.find(({ id }) => id === columnId)?.value;

  return options
    .filter(({ label }) => Array.isArray(selected) && selected.includes(label))
    .map(({ value }) => value);
}
