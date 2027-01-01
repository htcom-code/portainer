import { Plus, Webhook } from 'lucide-react';

import { Widget, WidgetBody, WidgetTitle } from '@@/Widget';
import { Button } from '@@/buttons';
import { TextTip } from '@@/Tip/TextTip';

import { WebhookSettings } from './types';
import { WebhookItem } from './WebhookItem';

interface Props {
  value: WebhookSettings[];
  hasPublicUrl: boolean;
  onChange(value: WebhookSettings[]): void;
}

export function WebhooksForm({ value, hasPublicUrl, onChange }: Props) {
  return (
    <Widget>
      <WidgetTitle icon={Webhook} title="Webhooks">
        <Button
          icon={Plus}
          color="secondary"
          data-cy="notifications-webhook-add"
          onClick={() => onChange([...value, newWebhook()])}
        >
          Add webhook
        </Button>
      </WidgetTitle>
      <WidgetBody>
        <TextTip color="blue" inline={false}>
          Portainer calls the address of a webhook when something happens. By
          default the call only says which event it is and where to read it, so
          that no details leave Portainer by themselves.
        </TextTip>

        {!hasPublicUrl && value.some((w) => w.format === 'reference') && (
          <TextTip color="orange" inline={false} className="mt-2">
            No public URL is set (Settings &gt; Authentication), so the calls
            cannot contain the address to read the event from.
          </TextTip>
        )}

        {value.length === 0 && (
          <p className="text-muted mt-4">There is no webhook yet.</p>
        )}

        {value.map((webhook, index) => (
          <WebhookItem
            // New webhooks have no ID until they are saved
            key={webhook.id || `new-${index}`}
            index={index}
            value={webhook}
            onChange={(change) =>
              onChange(
                value.map((w, i) => (i === index ? { ...w, ...change } : w))
              )
            }
            onRemove={() => onChange(value.filter((_, i) => i !== index))}
          />
        ))}
      </WidgetBody>
    </Widget>
  );
}

function newWebhook(): WebhookSettings {
  return {
    id: '',
    name: '',
    enabled: true,
    url: '',
    format: 'reference',
    events: [],
  };
}
