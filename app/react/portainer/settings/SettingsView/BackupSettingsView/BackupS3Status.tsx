import { isoDate, humanize } from '@/portainer/filters/filters';

import { Alert } from '@@/Alert';
import { TextTip } from '@@/Tip/TextTip';

import { useBackupS3Status } from './queries';

export function BackupS3Status() {
  const { data: status } = useBackupS3Status();

  if (!status) {
    return null;
  }

  if (!status.TimestampUTC) {
    return <TextTip color="blue">No backup has been stored in S3 yet.</TextTip>;
  }

  const time = isoDate(status.TimestampUTC);

  if (status.Failed) {
    return (
      <Alert color="error" title={`The backup of ${time} failed`}>
        {status.Error}
      </Alert>
    );
  }

  return (
    <>
      <TextTip color="blue">
        Last backup: {time}, {humanize(status.Size || 0)}, {status.ObjectName}
      </TextTip>
      {status.Warning && <TextTip color="orange">{status.Warning}</TextTip>}
    </>
  );
}
