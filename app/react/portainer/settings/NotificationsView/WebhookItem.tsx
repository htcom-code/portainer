import { FormControl } from '@@/form-components/FormControl';
import { Input, Select } from '@@/form-components/Input';
import { SwitchField } from '@@/form-components/SwitchField';
import { Button, LoadingButton } from '@@/buttons';

import { EventsField } from './EventsField';
import { useTestWebhook } from './queries';
import { TestResultMessage } from './TestResultMessage';
import { WebhookFormat, WebhookSettings } from './types';
import { WebhookSecret } from './WebhookSecret';

const formatOptions: Array<{
  value: WebhookFormat;
  label: string;
  description: string;
}> = [
  {
    value: 'reference',
    label: 'Reference - the receiver reads the event from Portainer',
    description:
      'Sends the ID, type and time of the event and the address to read it from. The receiver must be able to reach Portainer.',
  },
  {
    value: 'full',
    label: 'With details - for receivers that cannot reach Portainer',
    description:
      'Sends the details of the event too, such as the names of stacks, environments and users.',
  },
  {
    value: 'slack',
    label: 'Slack message',
    description: 'For an incoming webhook of Slack. Contains the details.',
  },
  {
    value: 'teams',
    label: 'Microsoft Teams message',
    description: 'For a workflow webhook of Teams. Contains the details.',
  },
];

interface Props {
  index: number;
  value: WebhookSettings;
  onChange(change: Partial<WebhookSettings>): void;
  onRemove(): void;
}

export function WebhookItem({ index, value, onChange, onRemove }: Props) {
  const testMutation = useTestWebhook();
  const id = `webhook-${index}`;
  const format = formatOptions.find((f) => f.value === value.format);
  const isSigned = value.format === 'reference' || value.format === 'full';

  return (
    <section
      className="form-horizontal mt-4 rounded border border-solid border-gray-5 p-4 th-dark:border-gray-9"
      aria-label={value.name || 'New webhook'}
    >
      <div className="form-group">
        <div className="col-sm-12">
          <SwitchField
            label="Enabled"
            labelClass="col-sm-3 col-lg-2"
            name={`${id}-enabled`}
            data-cy={`notifications-${id}-enabled`}
            checked={value.enabled}
            onChange={(enabled) => onChange({ enabled })}
          />
        </div>
      </div>

      <FormControl label="Name" inputId={`${id}-name`} required>
        <Input
          id={`${id}-name`}
          data-cy={`notifications-${id}-name`}
          value={value.name}
          onChange={(e) => onChange({ name: e.target.value })}
        />
      </FormControl>

      <FormControl label="Address" inputId={`${id}-url`} required>
        <Input
          id={`${id}-url`}
          data-cy={`notifications-${id}-url`}
          placeholder="https://hooks.example.com/portainer"
          value={value.url}
          onChange={(e) => onChange({ url: e.target.value })}
        />
      </FormControl>

      <FormControl label="Content" inputId={`${id}-format`}>
        <Select
          id={`${id}-format`}
          data-cy={`notifications-${id}-format`}
          options={formatOptions}
          value={value.format}
          onChange={(e) =>
            onChange({ format: e.target.value as WebhookFormat })
          }
        />
        <p className="text-muted small mt-1">{format?.description}</p>
      </FormControl>

      <EventsField
        name={id}
        value={value.events}
        onChange={(events) => onChange({ events })}
      />

      {isSigned && <WebhookSecret webhookId={value.id} />}

      <div className="flex flex-col items-start gap-2">
        <div className="flex gap-2">
          <LoadingButton
            type="button"
            color="default"
            className="!ml-0"
            data-cy={`notifications-${id}-test`}
            disabled={!value.name || !value.url}
            isLoading={testMutation.isLoading}
            loadingText="Calling..."
            onClick={() => testMutation.mutate(value)}
          >
            Send a test call
          </LoadingButton>
          <Button
            color="dangerlight"
            data-cy={`notifications-${id}-remove`}
            onClick={onRemove}
          >
            Remove
          </Button>
        </div>
        <TestResultMessage
          result={testMutation.data}
          success="The webhook accepted the call."
        />
      </div>
    </section>
  );
}
