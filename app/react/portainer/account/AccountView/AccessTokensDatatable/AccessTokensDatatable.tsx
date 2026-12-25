import { Key } from 'lucide-react';

import { Datatable } from '@@/datatables';
import { createPersistedStore } from '@@/datatables/types';
import { useTableState } from '@@/datatables/useTableState';

import { Widget } from '@@/Widget';

import { useAccessTokens } from '../../access-tokens/queries/useAccessTokens';
import { McpConnectionExample } from '../../access-tokens/McpConnectionExample';

import { columns } from './columns';
import { TableActions } from './TableActions';

const tableKey = 'access-tokens';
const store = createPersistedStore(tableKey);

export function AccessTokensDatatable() {
  const query = useAccessTokens();
  const tableState = useTableState(store, tableKey);

  return (
    <>
      <Datatable
        columns={columns}
        isLoading={query.isLoading}
        dataset={query.data || []}
        settingsManager={tableState}
        title="Access tokens"
        titleIcon={Key}
        renderTableActions={(selectedItems) => (
          <TableActions selectedItems={selectedItems} />
        )}
        data-cy="access-tokens-datatable"
      />
      <div className="row">
        <div className="col-sm-12">
          <Widget>
            <Widget.Body>
              <McpConnectionExample />
            </Widget.Body>
          </Widget>
        </div>
      </div>
    </>
  );
}
