import { truncateLeftRight } from '@/portainer/filters/filters';

import { HelpLink } from '@@/HelpLink';
import { Button, CopyButton } from '@@/buttons';
import { FormControl } from '@@/form-components/FormControl';

export function WebhookSettings({
  value,
  baseUrl,
  docsLink,
  onRegenerate,
}: {
  docsLink?: string;
  value: string;
  baseUrl: string;
  onRegenerate?(): void;
}) {
  const url = `${baseUrl}/${value}`;

  return (
    <FormControl
      label="Webhook URL"
      tooltip={
        !!docsLink && (
          <>
            See{' '}
            <HelpLink docLink={docsLink}>
              Portainer documentation on webhook usage
            </HelpLink>
            .
          </>
        )
      }
    >
      <div className="flex items-center gap-2">
        <span
          className="text-muted"
          aria-label="webhook url"
          role="textbox"
          aria-readonly
        >
          {truncateLeftRight(url)}
        </span>
        <CopyButton
          copyText={url}
          color="light"
          data-cy="copy-webhook-link-button"
        >
          Copy link
        </CopyButton>
        {onRegenerate && (
          <Button
            color="light"
            onClick={onRegenerate}
            title="Replaces the URL, and the secret with it. The current URL stops working once the settings are saved."
            data-cy="regenerate-webhook-button"
          >
            New URL
          </Button>
        )}
      </div>
    </FormControl>
  );
}
