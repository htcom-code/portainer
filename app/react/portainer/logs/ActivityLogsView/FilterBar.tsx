import { DownloadIcon } from 'lucide-react';

import { AutomationTestingProps } from '@/types';

import { Widget } from '@@/Widget';
import { TextTip } from '@@/Tip/TextTip';
import { Button } from '@@/buttons';

import { DateRangePicker } from '../components/DateRangePicker';

export function FilterBar({
  value,
  onChange,
  onExport,
  retentionText,
  'data-cy': dataCy,
}: {
  value: { start: Date; end: Date | null } | undefined;
  onChange: (value?: { start: Date; end: Date | null }) => void;
  onExport: () => void;
  retentionText: string;
} & AutomationTestingProps) {
  return (
    <Widget>
      <Widget.Body>
        <form className="form-horizontal">
          <DateRangePicker value={value} onChange={onChange} />

          <TextTip color="blue">{retentionText}</TextTip>

          <div className="mt-4">
            <Button
              color="primary"
              icon={DownloadIcon}
              onClick={onExport}
              className="!ml-0"
              data-cy={dataCy}
            >
              Export as CSV
            </Button>
          </div>
        </form>
      </Widget.Body>
    </Widget>
  );
}
