import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';

import axios, { parseAxiosError } from '@/portainer/services/axios/axios';
import { withError } from '@/react-tools/react-query';
import { StackId } from '@/react/common/stacks/types';

import { Button, CopyButton } from '@@/buttons';
import { SwitchField } from '@@/form-components/SwitchField';
import { TextTip } from '@@/Tip/TextTip';

export function WebhookSignatureField({
  checked,
  onChange,
  stackId,
}: {
  checked: boolean;
  onChange(checked: boolean): void;
  /** The stack, if its webhook is already saved: the secret exists from then on */
  stackId?: StackId;
}) {
  return (
    <div className="form-group">
      <div className="col-sm-12">
        <SwitchField
          name="webhookSignature"
          data-cy="gitops-webhook-signature-switch"
          checked={checked}
          label="Require a signature"
          labelClass="col-sm-3 col-lg-2"
          tooltip="Refuses calls to the webhook that are not signed with its secret. Enter the secret in the webhook settings of GitHub, Gitea or GitLab."
          onChange={onChange}
        />
      </div>

      {checked && (
        <div className="col-sm-12 mt-2">
          {stackId ? (
            <WebhookSecret stackId={stackId} />
          ) : (
            <TextTip color="blue">
              Save the settings and open them again to get the secret.
            </TextTip>
          )}
        </div>
      )}
    </div>
  );
}

function WebhookSecret({ stackId }: { stackId: StackId }) {
  const [isVisible, setIsVisible] = useState(false);
  const secretQuery = useWebhookSecret(stackId, isVisible);

  if (!secretQuery.data) {
    return (
      <Button
        color="light"
        onClick={() => setIsVisible(true)}
        disabled={secretQuery.isFetching}
        data-cy="show-webhook-secret-button"
      >
        Show secret
      </Button>
    );
  }

  return (
    <div className="flex items-center gap-2">
      <code className="break-all">{secretQuery.data}</code>
      <CopyButton
        copyText={secretQuery.data}
        color="light"
        data-cy="copy-webhook-secret-button"
      >
        Copy secret
      </CopyButton>
    </div>
  );
}

function useWebhookSecret(stackId: StackId, enabled: boolean) {
  return useQuery({
    queryKey: ['stacks', stackId, 'webhook_secret'],
    queryFn: () => getWebhookSecret(stackId),
    enabled,
    cacheTime: 0,
    ...withError('Unable to retrieve the webhook secret'),
  });
}

async function getWebhookSecret(stackId: StackId) {
  try {
    const { data } = await axios.get<{ secret: string }>(
      `/stacks/${stackId}/webhook_secret`
    );
    return data.secret;
  } catch (e) {
    throw parseAxiosError(e);
  }
}
