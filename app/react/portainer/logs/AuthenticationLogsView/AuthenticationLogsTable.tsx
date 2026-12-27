import { ColumnFiltersState } from '@tanstack/react-table';
import { History } from 'lucide-react';

import { Datatable } from '@@/datatables';
import { withColumnFilters } from '@@/datatables/extend-options/withColumnFilters';
import { BasicTableSettings } from '@@/datatables/types';
import { TableState } from '@@/datatables/useTableState';

import { AuthLog } from './types';
import { columns } from './columns';

export function AuthenticationLogsTable({
  dataset,
  page,
  onChangePage,
  totalCount,
  tableState,
  filters,
  onChangeFilters,
}: {
  dataset?: Array<AuthLog>;
  page: number;
  onChangePage(page: number): void;
  totalCount: number;
  tableState: TableState<BasicTableSettings>;
  filters: ColumnFiltersState;
  onChangeFilters(filters: ColumnFiltersState): void;
}) {
  return (
    <Datatable<AuthLog>
      title="Authentication events"
      titleIcon={History}
      columns={columns}
      dataset={dataset || []}
      isLoading={!dataset}
      settingsManager={tableState}
      extendTableOptions={withColumnFilters(filters, onChangeFilters)}
      page={page}
      onPageChange={onChangePage}
      isServerSidePagination
      totalCount={totalCount}
      getRowId={(row) => String(row.id)}
      disableSelect
      data-cy="authentication-logs-datatable"
    />
  );
}
