import { ComponentProps, useState } from 'react';

import { baseStackWebhookUrl } from '@/portainer/helpers/webhookHelper';
import { Authorized, useAuthorizations } from '@/react/hooks/useUser';
import { WebhookSettings } from '@/react/portainer/gitops/AutoUpdateFieldset/WebhookSettings';
import { WebhookSignatureField } from '@/react/portainer/gitops/AutoUpdateFieldset/WebhookSignatureField';
import { WebhookVariablesField } from '@/react/portainer/gitops/AutoUpdateFieldset/WebhookVariablesField';

import { FormSection } from '@@/form-components/FormSection';
import { SwitchField } from '@@/form-components/SwitchField';

type SignatureProps = ComponentProps<typeof WebhookSignatureField>;
type VariablesProps = ComponentProps<typeof WebhookVariablesField>;

export function WebhookFieldset({
  value,
  onChange,
  webhookId,
  onRegenerate,
  signature,
  variables,
}: {
  value: boolean;
  onChange(value: boolean): void;
  webhookId: string;
  onRegenerate?(): void;
  /** Offers the signature check, for a stack that exists already */
  signature?: SignatureProps;
  /** Offers the variables that a call may set, for a stack that exists already */
  variables?: VariablesProps;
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
        onRegenerate={onRegenerate}
        signature={signature}
        variables={variables}
      />
    </Authorized>
  );
}

export function AuthorizedWebhook({
  value,
  onChange,
  disabled,
  webhookId,
  onRegenerate,
  signature,
  variables,
}: {
  value: boolean;
  onChange(value: boolean): void;
  disabled?: boolean;
  webhookId: string;
  onRegenerate?(): void;
  /** Offers the signature check, for a stack that exists already */
  signature?: SignatureProps;
  /** Offers the variables that a call may set, for a stack that exists already */
  variables?: VariablesProps;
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
          <WebhookSettings
            baseUrl={baseStackWebhookUrl()}
            value={webhookId}
            onRegenerate={onRegenerate}
          />
          {signature && (
            <WebhookSignatureField
              checked={signature.checked}
              onChange={signature.onChange}
              stackId={signature.stackId}
            />
          )}
          {variables && (
            <WebhookVariablesField
              value={variables.value}
              onChange={variables.onChange}
            />
          )}
        </>
      )}
    </FormSection>
  );
}
