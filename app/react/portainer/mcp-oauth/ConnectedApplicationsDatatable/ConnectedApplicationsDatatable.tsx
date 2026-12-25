import { Plug } from 'lucide-react';
import { useMemo } from 'react';

import { notifySuccess } from '@/portainer/services/notifications';

import { Datatable } from '@@/datatables';
import { createPersistedStore } from '@@/datatables/types';
import { useTableState } from '@@/datatables/useTableState';
import { DeleteButton } from '@@/buttons/DeleteButton';

import { useConnectedApplications } from '../queries/useConnectedApplications';
import { useDisconnectApplications } from '../queries/useDisconnectApplications';
import { ConnectedApplication } from '../types';

import { buildColumns } from './columns';

const ownStore = createPersistedStore('mcp-connected-applications');
const allStore = createPersistedStore('mcp-connected-applications-all');

interface Props {
  /** List the applications of every user (administrators only) */
  all?: boolean;
}

/**
 * The applications that were given access to the MCP endpoint with OAuth. Users see and disconnect
 * their own; with `all`, an administrator sees and disconnects everyone's.
 */
export function ConnectedApplicationsDatatable({ all = false }: Props) {
  const query = useConnectedApplications({ all });
  const tableKey = all
    ? 'mcp-connected-applications-all'
    : 'mcp-connected-applications';
  const tableState = useTableState(all ? allStore : ownStore, tableKey);
  const columns = useMemo(() => buildColumns(all), [all]);

  // On the account page the list only appears once there is something in it
  if (!all && (query.data || []).length === 0) {
    return null;
  }

  return (
    <Datatable
      columns={columns}
      isLoading={query.isLoading}
      dataset={query.data || []}
      settingsManager={tableState}
      getRowId={(row) => String(row.Id)}
      title={
        all
          ? 'Applications connected to the MCP endpoint'
          : 'Connected applications'
      }
      titleIcon={Plug}
      description={
        all
          ? 'Applications that users connected to the MCP endpoint by signing in.'
          : 'Applications you connected to the MCP endpoint of this Portainer by signing in. A disconnected application has to ask for access again.'
      }
      emptyContentLabel="No connected application"
      renderTableActions={(selectedItems) => (
        <DisconnectButton selectedItems={selectedItems} />
      )}
      data-cy={tableKey}
    />
  );
}

function DisconnectButton({
  selectedItems,
}: {
  selectedItems: ConnectedApplication[];
}) {
  const mutation = useDisconnectApplications();

  return (
    <DeleteButton
      disabled={selectedItems.length === 0}
      confirmMessage="Do you want to disconnect the selected application(s)? They stop working at once and have to ask for access again."
      onConfirmed={() =>
        mutation.mutate(
          selectedItems.map((item) => item.Id),
          {
            onSuccess() {
              notifySuccess('Success', 'Application(s) disconnected');
            },
          }
        )
      }
      data-cy="mcp-connected-applications-disconnect-button"
    >
      Disconnect
    </DeleteButton>
  );
}
