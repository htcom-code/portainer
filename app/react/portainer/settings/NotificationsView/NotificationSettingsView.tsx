import { useState } from 'react';
import { Siren } from 'lucide-react';

import { notifySuccess } from '@/portainer/services/notifications';

import { PageHeader } from '@@/PageHeader';
import { Widget, WidgetBody, WidgetTitle } from '@@/Widget';
import { FormControl } from '@@/form-components/FormControl';
import { Input } from '@@/form-components/Input';
import { LoadingButton } from '@@/buttons';

import { useSettings } from '../queries';

import { DeliveriesDatatable } from './DeliveriesDatatable';
import { EmailForm } from './EmailForm';
import {
  useNotificationSettings,
  useUpdateNotificationSettings,
} from './queries';
import { NotificationSettings, NotificationSettingsResponse } from './types';
import { WebhooksForm } from './WebhooksForm';

export function NotificationSettingsView() {
  const settingsQuery = useNotificationSettings();

  return (
    <>
      <PageHeader
        title="Notifications"
        breadcrumbs={[
          { label: 'Settings', link: 'portainer.settings' },
          'Notifications',
        ]}
        reload
      />

      {settingsQuery.data && <SettingsForm stored={settingsQuery.data} />}

      <DeliveriesDatatable />
    </>
  );
}

interface FormValues extends NotificationSettings {
  recipients: string;
}

function SettingsForm({ stored }: { stored: NotificationSettingsResponse }) {
  const mutation = useUpdateNotificationSettings();
  const publicUrlQuery = useSettings((settings) => settings.PublicURL);

  // Until something is edited the form shows what is stored
  const [edited, setEdited] = useState<FormValues | null>(null);
  const values = edited || toFormValues(stored);
  const { email, webhooks, failedSignIns } = values;

  return (
    <div className="mx-4 mb-4 flex flex-col gap-4">
      <EmailForm
        value={email}
        recipients={values.recipients}
        hasPassword={stored.hasEmailPassword}
        onChange={(change) => update({ email: { ...email, ...change } })}
        onChangeRecipients={(recipients) =>
          update({
            recipients,
            email: { ...email, recipients: toAddresses(recipients) },
          })
        }
      />

      <WebhooksForm
        value={webhooks}
        hasPublicUrl={!publicUrlQuery.isSuccess || !!publicUrlQuery.data}
        onChange={(changed) => update({ webhooks: changed })}
      />

      <Widget>
        <WidgetTitle icon={Siren} title="Many failed sign-ins" />
        <WidgetBody>
          <div className="form-horizontal">
            <FormControl label="Failed sign-ins" inputId="failed-count">
              <Input
                id="failed-count"
                data-cy="notifications-failed-count"
                type="number"
                min={1}
                max={1000}
                value={failedSignIns.count || ''}
                onChange={(e) =>
                  update({
                    failedSignIns: {
                      ...failedSignIns,
                      count: Number(e.target.value),
                    },
                  })
                }
              />
            </FormControl>
            <FormControl label="Within minutes" inputId="failed-minutes">
              <Input
                id="failed-minutes"
                data-cy="notifications-failed-minutes"
                type="number"
                min={1}
                max={1440}
                value={failedSignIns.minutes || ''}
                onChange={(e) =>
                  update({
                    failedSignIns: {
                      ...failedSignIns,
                      minutes: Number(e.target.value),
                    },
                  })
                }
              />
              <p className="text-muted small mt-1">
                All users together. After an event there is no other one for the
                same time.
              </p>
            </FormControl>
          </div>
        </WidgetBody>
      </Widget>

      <div>
        <LoadingButton
          type="button"
          className="!ml-0"
          data-cy="notifications-save"
          disabled={!edited}
          isLoading={mutation.isLoading}
          loadingText="Saving..."
          onClick={handleSave}
        >
          Save notification settings
        </LoadingButton>
      </div>
    </div>
  );

  function update(change: Partial<FormValues>) {
    setEdited({ ...values, ...change });
  }

  function handleSave() {
    mutation.mutate(
      { email, webhooks, failedSignIns },
      {
        onSuccess() {
          // Shows what is stored again, without the password that was entered
          setEdited(null);
          notifySuccess('Success', 'Notification settings saved');
        },
      }
    );
  }
}

function toFormValues({
  email,
  webhooks,
  failedSignIns,
}: NotificationSettingsResponse): FormValues {
  return {
    email,
    webhooks,
    failedSignIns,
    recipients: email.recipients.join('\n'),
  };
}

function toAddresses(text: string) {
  return text.split(/[\s,;]+/).filter(Boolean);
}
