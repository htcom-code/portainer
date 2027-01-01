import { createColumnHelper } from '@tanstack/react-table';
import { Send } from 'lucide-react';

import { isoDateFromTimestamp } from '@/portainer/filters/filters';
import { notifySuccess } from '@/portainer/services/notifications';

import { Datatable } from '@@/datatables';
import { createPersistedStore } from '@@/datatables/types';
import { useTableState } from '@@/datatables/useTableState';
import { Badge, BadgeType } from '@@/Badge';
import { LoadingButton } from '@@/buttons';

import { useDeliveries, useRetryDelivery } from './queries';
import { Delivery, eventOptions } from './types';

const tableKey = 'notification-deliveries';
const store = createPersistedStore(tableKey, { id: 'timestamp', desc: true });

const states: Record<Delivery['state'], { label: string; type: BadgeType }> = {
  pending: { label: 'Waiting', type: 'info' },
  sent: { label: 'Sent', type: 'success' },
  failed: { label: 'Failed', type: 'danger' },
  skipped: { label: 'Skipped', type: 'muted' },
};

const columnHelper = createColumnHelper<Delivery>();

const columns = [
  columnHelper.accessor('timestamp', {
    id: 'timestamp',
    header: 'Time',
    cell: ({ getValue }) => isoDateFromTimestamp(getValue()),
  }),
  columnHelper.accessor((delivery) => eventLabel(delivery.eventType), {
    id: 'event',
    header: 'Event',
  }),
  columnHelper.accessor('targetName', { id: 'target', header: 'Sent to' }),
  columnHelper.accessor((delivery) => states[delivery.state].label, {
    id: 'state',
    header: 'State',
    cell: ({ row: { original: delivery } }) => (
      <>
        <Badge type={states[delivery.state].type}>
          {states[delivery.state].label}
        </Badge>
        {delivery.error && (
          <div className="text-muted small min-w-52 whitespace-normal [overflow-wrap:anywhere]">
            {delivery.error}
          </div>
        )}
        {!!delivery.nextAttemptAt && delivery.attempts > 0 && (
          <div className="text-muted small">
            Next attempt: {isoDateFromTimestamp(delivery.nextAttemptAt)}
          </div>
        )}
      </>
    ),
  }),
  columnHelper.accessor('attempts', { id: 'attempts', header: 'Attempts' }),
  columnHelper.display({
    id: 'actions',
    header: 'Actions',
    cell: ({ row: { original: delivery } }) => (
      <RetryButton delivery={delivery} />
    ),
  }),
];

export function DeliveriesDatatable() {
  const query = useDeliveries();
  const tableState = useTableState(store, tableKey);

  return (
    <Datatable
      title="Deliveries"
      titleIcon={Send}
      description="The last 200 deliveries. A failed one is tried again after 1 minute, 5 minutes, 30 minutes, 2 hours and 12 hours."
      columns={columns}
      dataset={query.data || []}
      isLoading={query.isLoading}
      settingsManager={tableState}
      getRowId={(delivery) => String(delivery.id)}
      emptyContentLabel="Nothing was sent yet"
      disableSelect
      data-cy="notification-deliveries-datatable"
    />
  );
}

function RetryButton({ delivery }: { delivery: Delivery }) {
  const mutation = useRetryDelivery();

  if (delivery.state !== 'failed' && delivery.state !== 'skipped') {
    return null;
  }

  return (
    <LoadingButton
      type="button"
      size="xsmall"
      color="default"
      data-cy={`notification-delivery-retry-${delivery.id}`}
      isLoading={mutation.isLoading}
      loadingText="Sending..."
      onClick={() =>
        mutation.mutate(delivery.id, {
          onSuccess() {
            notifySuccess('Success', 'The delivery is being sent again');
          },
        })
      }
    >
      Send again
    </LoadingButton>
  );
}

function eventLabel(eventType: string) {
  return eventOptions.find((e) => e.value === eventType)?.label || eventType;
}
