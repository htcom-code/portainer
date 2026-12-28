import { useQuery } from '@tanstack/react-query';

import { getBackupStatus } from '@/portainer/services/api/backup.service';
import { withError } from '@/react-tools/react-query';

import { queryKeys } from './queryKeys';

export function useBackupS3Status({ enabled }: { enabled?: boolean } = {}) {
  return useQuery(queryKeys.backupS3Status(), getBackupStatus, {
    enabled,
    ...withError('Unable to retrieve the result of the last S3 backup'),
  });
}
