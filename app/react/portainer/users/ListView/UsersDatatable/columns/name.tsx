import { CellContext } from '@tanstack/react-table';

import { useCurrentUser } from '@/react/hooks/useUser';

import { Badge } from '@@/Badge';
import { Link } from '@@/Link';

import { DecoratedUser } from '../types';

import { helper } from './helper';

export const name = helper.accessor('Username', {
  header: 'Name',
  cell: Cell,
});

function Cell({
  getValue,
  row: { original: item },
}: CellContext<DecoratedUser, 'string'>) {
  const { isPureAdmin } = useCurrentUser();
  const name = getValue();

  if (!isPureAdmin) {
    return <>{name}</>;
  }

  return (
    <span className="flex items-center gap-2">
      <Link
        to=".user"
        params={{ id: item.Id }}
        data-cy={`user-link-${item.Username}`}
      >
        {name}
      </Link>
      {item.PendingApproval && <Badge type="warn">waiting for approval</Badge>}
    </span>
  );
}
