import { baseHref } from '@/portainer/helpers/pathHelper';

import { Button, CopyButton, LoadingButton } from '@@/buttons';
import { Code } from '@@/Code';
import { confirmDestructive } from '@@/modals/confirm';
import { buildConfirmButton } from '@@/modals/utils';

import { useWebhookSecret } from './queries';

/** What the receiver of a webhook needs to check the calls and to read events. */
export function WebhookSecret({ webhookId }: { webhookId: string }) {
  const secretMutation = useWebhookSecret(webhookId);
  const secret = secretMutation.data?.secret;

  return (
    <div className="form-group">
      <span className="col-sm-3 col-lg-2 control-label text-left">Secret</span>
      <div className="col-sm-9 col-lg-10 pt-1">{renderContent()}</div>
    </div>
  );

  function renderContent() {
    if (!webhookId) {
      return (
        <span className="text-muted small">
          Created when the webhook is saved.
        </span>
      );
    }

    if (!secret) {
      return (
        <LoadingButton
          type="button"
          color="default"
          className="!ml-0"
          data-cy="notifications-webhook-secret-show"
          isLoading={secretMutation.isLoading}
          loadingText="Loading..."
          onClick={() => secretMutation.mutate({ renew: false })}
        >
          Show secret
        </LoadingButton>
      );
    }

    return (
      <div className="flex flex-col gap-2">
        <div className="flex items-center gap-2">
          <code className="break-all">{secret}</code>
          <CopyButton
            copyText={secret}
            data-cy="notifications-webhook-secret-copy"
          >
            Copy
          </CopyButton>
          <Button
            color="dangerlight"
            data-cy="notifications-webhook-secret-renew"
            onClick={handleRenew}
          >
            Replace
          </Button>
        </div>
        <p className="text-muted small">
          The header X-Hub-Signature-256 of each call is the HMAC-SHA256 of the
          body with this secret. The receiver reads events with the secret in
          the header X-Webhook-Secret. To catch up on missed calls, it asks for
          all events after the last one it knows:
        </p>
        <Code showCopyButton>{eventsUrl(webhookId)}</Code>
      </div>
    );
  }

  async function handleRenew() {
    const confirmed = await confirmDestructive({
      title: 'Replace the secret?',
      message:
        'The current secret stops working at once. The receiver needs the new one to check calls and to read events.',
      confirmButton: buildConfirmButton('Replace', 'danger'),
    });

    if (confirmed) {
      secretMutation.mutate({ renew: true });
    }
  }
}

function eventsUrl(webhookId: string) {
  const base = `${window.location.origin}${baseHref()}`.replace(/\/$/, '');

  return `${base}/api/notifications/webhooks/${webhookId}/events?after=0`;
}
