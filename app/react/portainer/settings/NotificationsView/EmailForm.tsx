import { Mail } from 'lucide-react';

import { Widget, WidgetBody, WidgetTitle } from '@@/Widget';
import { FormControl } from '@@/form-components/FormControl';
import { FormSectionTitle } from '@@/form-components/FormSectionTitle';
import { Input, Select } from '@@/form-components/Input';
import { SwitchField } from '@@/form-components/SwitchField';
import { LoadingButton } from '@@/buttons';
import { TextTip } from '@@/Tip/TextTip';

import { EventsField } from './EventsField';
import { useTestEmail } from './queries';
import { TestResultMessage } from './TestResultMessage';
import { EmailSecurity, EmailSettings } from './types';

const securityOptions: Array<{
  value: EmailSecurity;
  label: string;
  port: number;
}> = [
  { value: 'starttls', label: 'STARTTLS required', port: 587 },
  { value: 'ssl', label: 'SSL/TLS', port: 465 },
  {
    value: 'auto',
    label: 'Automatic - STARTTLS if the server offers it',
    port: 25,
  },
];

interface Props {
  value: EmailSettings;
  /** As it is entered, with a line for each address */
  recipients: string;
  hasPassword: boolean;
  onChange(change: Partial<EmailSettings>): void;
  onChangeRecipients(recipients: string): void;
}

export function EmailForm({
  value,
  recipients,
  hasPassword,
  onChange,
  onChangeRecipients,
}: Props) {
  const testMutation = useTestEmail();
  const canTest =
    !!value.host && !!value.fromAddress && value.recipients.length > 0;

  return (
    <Widget>
      <WidgetTitle icon={Mail} title="E-mail" />
      <WidgetBody>
        <div className="form-horizontal">
          <div className="form-group">
            <div className="col-sm-12">
              <SwitchField
                label="Send e-mails"
                labelClass="col-sm-3 col-lg-2"
                name="email-enabled"
                data-cy="notifications-email-enabled"
                checked={value.enabled}
                onChange={(enabled) => onChange({ enabled })}
              />
              <p className="text-muted small mt-1">
                While it is off, nothing is sent and the values are kept.
              </p>
            </div>
          </div>

          <FormSectionTitle>Mail server</FormSectionTitle>

          <FormControl label="Server" inputId="email-host">
            <Input
              id="email-host"
              data-cy="notifications-email-host"
              placeholder="smtp.example.com"
              value={value.host}
              onChange={(e) => onChange({ host: e.target.value })}
            />
          </FormControl>

          <FormControl label="Security" inputId="email-security">
            <Select
              id="email-security"
              data-cy="notifications-email-security"
              options={securityOptions}
              value={value.security}
              onChange={(e) =>
                handleChangeSecurity(e.target.value as EmailSecurity)
              }
            />
            {value.security === 'auto' && (
              <TextTip color="orange" className="mt-1">
                If the server does not offer STARTTLS, everything is sent
                without encryption, the password too.
              </TextTip>
            )}
          </FormControl>

          <FormControl label="Port" inputId="email-port">
            <Input
              id="email-port"
              data-cy="notifications-email-port"
              type="number"
              min={1}
              max={65535}
              value={value.port || ''}
              onChange={(e) => onChange({ port: Number(e.target.value) })}
            />
          </FormControl>

          <FormControl label="User" inputId="email-username">
            <Input
              id="email-username"
              data-cy="notifications-email-username"
              autoComplete="off"
              placeholder="leave empty for a server without sign-in"
              value={value.username}
              onChange={(e) => onChange({ username: e.target.value })}
            />
          </FormControl>

          {value.username && (
            <FormControl label="Password" inputId="email-password">
              <Input
                id="email-password"
                data-cy="notifications-email-password"
                type="password"
                autoComplete="new-password"
                placeholder={
                  hasPassword ? 'saved, enter a new one to replace it' : ''
                }
                value={value.password || ''}
                onChange={(e) => onChange({ password: e.target.value })}
              />
            </FormControl>
          )}

          <FormSectionTitle>Message</FormSectionTitle>

          <FormControl label="Sender name" inputId="email-from-name">
            <Input
              id="email-from-name"
              data-cy="notifications-email-from-name"
              value={value.fromName}
              onChange={(e) => onChange({ fromName: e.target.value })}
            />
          </FormControl>

          <FormControl label="Sender address" inputId="email-from-address">
            <Input
              id="email-from-address"
              data-cy="notifications-email-from-address"
              placeholder="portainer@example.com"
              value={value.fromAddress}
              onChange={(e) => onChange({ fromAddress: e.target.value })}
            />
          </FormControl>

          <FormControl label="Recipients" inputId="email-recipients">
            <textarea
              id="email-recipients"
              data-cy="notifications-email-recipients"
              className="form-control"
              rows={3}
              placeholder="one address per line"
              value={recipients}
              onChange={(e) => onChangeRecipients(e.target.value)}
            />
          </FormControl>

          <EventsField
            name="email"
            value={value.events}
            onChange={(events) => onChange({ events })}
          />

          <div className="form-group">
            <div className="col-sm-12 flex flex-col items-start gap-2">
              <LoadingButton
                type="button"
                color="default"
                className="!ml-0"
                data-cy="notifications-email-test"
                disabled={!canTest}
                isLoading={testMutation.isLoading}
                loadingText="Sending..."
                onClick={() => testMutation.mutate(value)}
              >
                Send a test e-mail
              </LoadingButton>
              <span className="text-muted small">
                Goes to all recipients, with the values above. They do not have
                to be saved.
              </span>
              <TestResultMessage
                result={testMutation.data}
                success="Sent. Check the inbox, and the spam folder too."
              />
            </div>
          </div>
        </div>
      </WidgetBody>
    </Widget>
  );

  function handleChangeSecurity(security: EmailSecurity) {
    const option = securityOptions.find((o) => o.value === security);

    onChange({ security, port: option?.port });
  }
}
