import { ComponentProps, useState } from 'react';

import { baseStackWebhookUrl } from '@/portainer/helpers/webhookHelper';
import { Authorized, useAuthorizations } from '@/react/hooks/useUser';
import { WebhookSettings } from '@/react/portainer/gitops/AutoUpdateFieldset/WebhookSettings';
import { WebhookSignatureField } from '@/react/portainer/gitops/AutoUpdateFieldset/WebhookSignatureField';

import { FormSection } from '@@/form-components/FormSection';
import { SwitchField } from '@@/form-components/SwitchField';

type SignatureProps = ComponentProps<typeof WebhookSignatureField>;

export function WebhookFieldset({
  value,
  onChange,
  webhookId,
  signature,
}: {
  value: boolean;
  onChange(value: boolean): void;
  webhookId: string;
  /** Offers the signature check, for a stack that exists already */
  signature?: SignatureProps;
}) {
  const [hasWebhook] = useState(() => value);
  const authQuery = useAuthorizations(
    hasWebhook ? ['PortainerWebhookDelete'] : ['PortainerWebhookCreate']
  );

  return (
    <Authorized
      authorizations={[
        'PortainerWebhookCreate',
        'PortainerWebhookList',
        'PortainerWebhookDelete',
      ]}
      adminOnlyCE
    >
      <AuthorizedWebhook
        value={value}
        onChange={onChange}
        disabled={!authQuery.authorized}
        webhookId={webhookId}
        signature={signature}
      />
    </Authorized>
  );
}

export function AuthorizedWebhook({
  value,
  onChange,
  disabled,
  webhookId,
  signature,
}: {
  value: boolean;
  onChange(value: boolean): void;
  disabled?: boolean;
  webhookId: string;
  /** Offers the signature check, for a stack that exists already */
  signature?: SignatureProps;
}) {
  return (
    <FormSection title="Webhooks">
      <SwitchField
        name="enableWebhook"
        checked={value}
        onChange={(checked) => onChange(checked)}
        labelClass="col-sm-2"
        tooltip="Create a webhook (or callback URI) to automate the update of this stack. Sending a POST request to this callback URI will pull the most up-to-date version of the associated image and re-deploy this stack."
        label="Create a Stack webhook"
        data-cy="stack-webhook-switch"
        disabled={disabled}
      />
      {value && (
        <>
          <WebhookSettings baseUrl={baseStackWebhookUrl()} value={webhookId} />
          {signature && (
            <WebhookSignatureField
              checked={signature.checked}
              onChange={signature.onChange}
              stackId={signature.stackId}
            />
          )}
        </>
      )}
    </FormSection>
  );
}
