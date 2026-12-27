import { createColumnHelper } from '@tanstack/react-table';
import { Check, X } from 'lucide-react';

import { isoDateFromTimestamp } from '@/portainer/filters/filters';

import { multiple } from '@@/datatables/filter-types';
import { filterHOC } from '@@/datatables/Filter';
import { Icon } from '@@/Icon';

import { ActivityType, AuthLog, AuthMethodType } from './types';

const activityTypesProps = {
  [ActivityType.AuthSuccess]: {
    label: 'Authentication success',
    icon: Check,
    mode: 'success',
  },
  [ActivityType.AuthFailure]: {
    label: 'Authentication failure',
    icon: X,
    mode: 'danger',
  },
  [ActivityType.Logout]: { label: 'Logout', icon: undefined, mode: undefined },
} as const;

// The filters list every value and not only those on the page, because the server filters.
export const contextOptions = [
  AuthMethodType.Internal,
  AuthMethodType.LDAP,
  AuthMethodType.OAuth,
].map((value) => ({ value, label: AuthMethodType[value] }));

export const typeOptions = [
  ActivityType.AuthSuccess,
  ActivityType.AuthFailure,
  ActivityType.Logout,
].map((value) => ({ value, label: activityTypesProps[value].label }));

const columnHelper = createColumnHelper<AuthLog>();

export const columns = [
  columnHelper.accessor('timestamp', {
    id: 'Timestamp',
    header: 'Time',
    cell: ({ getValue }) => {
      const value = getValue();
      return value ? isoDateFromTimestamp(value) : '';
    },
  }),
  columnHelper.accessor('origin', {
    id: 'Origin',
    header: 'Origin',
  }),
  columnHelper.accessor(({ context }) => AuthMethodType[context] || '', {
    id: 'Context',
    header: 'Context',
    enableColumnFilter: true,
    filterFn: multiple,
    meta: {
      filter: filterHOC('Filter by context', () =>
        contextOptions.map(({ label }) => label)
      ),
    },
  }),
  columnHelper.accessor('username', {
    id: 'Username',
    header: 'User',
    // The server does not record a name that no user has
    cell: ({ getValue }) => getValue() || 'Unknown user',
  }),

  columnHelper.accessor((item) => activityTypesProps[item.type].label, {
    id: 'Type',
    header: 'Result',
    enableColumnFilter: true,
    filterFn: multiple,
    meta: {
      filter: filterHOC('Filter by result', () =>
        typeOptions.map(({ label }) => label)
      ),
    },
    cell({ row: { original: item } }) {
      const props = activityTypesProps[item.type];
      if (!props) {
        return null;
      }

      const { label, icon, mode } = props;

      return (
        <span className="flex items-center gap-1">
          {label}
          {icon && mode && <Icon icon={icon} mode={mode} />}
        </span>
      );
    },
  }),
];
