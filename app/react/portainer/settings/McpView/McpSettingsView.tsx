import { FormEvent, useState } from 'react';
import { Server } from 'lucide-react';

import { notifySuccess } from '@/portainer/services/notifications';
import { mcpEndpointUrl } from '@/react/portainer/account/access-tokens/McpConnectionExample';

import { PageHeader } from '@@/PageHeader';
import { Widget, WidgetBody, WidgetTitle } from '@@/Widget';
import { SwitchField } from '@@/form-components/SwitchField';
import { FormSectionTitle } from '@@/form-components/FormSectionTitle';
import { Checkbox } from '@@/form-components/Checkbox';
import { LoadingButton } from '@@/buttons';
import { TextTip } from '@@/Tip/TextTip';
import { Code } from '@@/Code';
import { confirm } from '@@/modals/confirm';
import { ModalType } from '@@/modals';
import { buildConfirmButton } from '@@/modals/utils';

import { useSettings, useUpdateSettingsMutation } from '../queries';

import { McpOAuthSettings } from './McpOAuthSettings';
import {
  McpFormValues,
  profileOptions,
  riskyChanges,
  toFormValues,
  toSettingsPayload,
} from './mcp-settings';

const labelClass = 'col-sm-3 col-lg-2';

export function McpSettingsView() {
  const settingsQuery = useSettings();
  const mutation = useUpdateSettingsMutation();

  const stored = toFormValues(
    settingsQuery.data?.EnableMCPServer,
    settingsQuery.data?.MCPSettings
  );

  // Until something is edited the form shows what is stored. After a save
  // the stored values equal the edited ones, so the form is clean again.
  const [edited, setEdited] = useState<McpFormValues | null>(null);
  const values = edited || stored;

  const isDirty = JSON.stringify(values) !== JSON.stringify(stored);
  const noProfile = values.profiles.length === 0;
  const publicUrl = settingsQuery.data?.PublicURL || '';

  return (
    <>
      <PageHeader
        title="MCP"
        breadcrumbs={[{ label: 'Settings', link: 'portainer.settings' }, 'MCP']}
        reload
      />

      <div className="row">
        <div className="col-sm-12">
          <Widget>
            <WidgetTitle icon={Server} title="MCP endpoint" />
            <WidgetBody>
              <form className="form-horizontal" onSubmit={handleSubmit}>
                <TextTip color="blue">
                  The MCP endpoint lets an AI assistant, such as Claude Code,
                  work with this Portainer instance on behalf of a user. A
                  client connects with an access token of that user and can do
                  nothing the user could not do, and only what is allowed below.
                </TextTip>

                <div className="form-group">
                  <div className="col-sm-12">
                    <SwitchField
                      label="Enable the MCP endpoint"
                      labelClass={labelClass}
                      name="enabled"
                      data-cy="mcp-settings-enabled"
                      checked={values.enabled}
                      onChange={(enabled) => update({ enabled })}
                    />
                    <p className="text-muted small mt-1">
                      While it is off, the endpoint answers as if it did not
                      exist.
                    </p>
                  </div>
                </div>

                <div className="form-group">
                  <span className={`${labelClass} control-label text-left`}>
                    Endpoint address
                  </span>
                  <div className="col-sm-9 col-lg-10">
                    <Code showCopyButton>{mcpEndpointUrl(publicUrl)}</Code>
                    <p className="text-muted small mt-1">
                      {publicUrl
                        ? 'Below the public URL of this instance (Settings > Authentication).'
                        : 'Derived from the address this page is served from, because no public URL is set (Settings > Authentication).'}{' '}
                      Clients authenticate with the X-API-KEY header and an
                      access token; see My account &gt; Access tokens. Or, when
                      it is enabled below, by signing in with OAuth.
                    </p>
                  </div>
                </div>

                <FormSectionTitle>What clients may do</FormSectionTitle>

                <div className="form-group">
                  <div className="col-sm-12">
                    <SwitchField
                      label="Allow writes"
                      labelClass={labelClass}
                      name="allowWrites"
                      data-cy="mcp-settings-allow-writes"
                      checked={values.allowWrites}
                      onChange={(allowWrites) => update({ allowWrites })}
                    />
                    <p className="text-muted small mt-1">
                      Off: clients can only read. On: clients can create, change
                      and delete whatever their user can, which includes
                      starting containers that print any secret they can reach.
                      A read-only access token stays read-only either way.
                    </p>
                  </div>
                </div>

                <div className="form-group">
                  <div className="col-sm-12">
                    <SwitchField
                      label="Allow proxies"
                      labelClass={labelClass}
                      name="enableProxy"
                      data-cy="mcp-settings-enable-proxy"
                      checked={values.enableProxy}
                      onChange={(enableProxy) => update({ enableProxy })}
                    />
                    <p className="text-muted small mt-1">
                      On: clients get two tools that send any request to the
                      Docker and Kubernetes API of an environment (GET only
                      while writes are off). Off: clients only have the tools
                      for Portainer&apos;s own API.
                    </p>
                  </div>
                </div>

                <div className="form-group">
                  <div className="col-sm-12">
                    <SwitchField
                      label="Expose secret values"
                      labelClass={labelClass}
                      name="exposeSecretValues"
                      data-cy="mcp-settings-expose-secret-values"
                      checked={values.exposeSecretValues}
                      onChange={(exposeSecretValues) =>
                        update({ exposeSecretValues })
                      }
                    />
                    <p className="text-muted small mt-1">
                      Off: environment variable values, Kubernetes Secret data,
                      edge keys and webhook tokens are replaced by [REDACTED]
                      before they are sent to the client. On: they are sent as
                      they are. ConfigMaps, stack files, Helm values, container
                      labels and logs are never redacted.
                    </p>
                  </div>
                </div>

                <div className="form-group">
                  <div className="col-sm-12">
                    <SwitchField
                      label="Deliver the operating guide"
                      labelClass={labelClass}
                      name="guidance"
                      data-cy="mcp-settings-guidance"
                      checked={values.guidance}
                      onChange={(guidance) => update({ guidance })}
                    />
                    <p className="text-muted small mt-1">
                      On: the first tool call of a client is answered with the
                      guide on how to use the tools, and the client repeats the
                      call. Off: the guide is only available on request, and a
                      script that does not expect it is not interrupted.
                    </p>
                  </div>
                </div>

                <FormSectionTitle>Groups of tools</FormSectionTitle>
                <p className="text-muted small">
                  Each group adds its tools to what clients see. Fewer groups
                  mean a smaller tool list for the model to read.
                </p>

                {profileOptions.map((profile) => (
                  <div className="form-group" key={profile.value}>
                    <div className="col-sm-12">
                      <Checkbox
                        id={`mcp-profile-${profile.value}`}
                        data-cy={`mcp-settings-profile-${profile.value}`}
                        label={profile.label}
                        checked={values.profiles.includes(profile.value)}
                        onChange={(e) =>
                          toggleProfile(profile.value, e.target.checked)
                        }
                      />
                      <span className="text-muted small ml-2">
                        {profile.description}
                      </span>
                    </div>
                  </div>
                ))}

                {noProfile && (
                  <TextTip color="orange">Select at least one group.</TextTip>
                )}

                <div className="form-group">
                  <div className="col-sm-12">
                    <LoadingButton
                      type="submit"
                      data-cy="mcp-settings-save-button"
                      disabled={
                        !isDirty || noProfile || settingsQuery.isLoading
                      }
                      isLoading={mutation.isLoading}
                      loadingText="Saving..."
                    >
                      Save MCP settings
                    </LoadingButton>
                  </div>
                </div>
              </form>
            </WidgetBody>
          </Widget>
        </div>
      </div>

      <McpOAuthSettings />
    </>
  );

  function update(change: Partial<McpFormValues>) {
    setEdited({ ...values, ...change });
  }

  function toggleProfile(profile: string, selected: boolean) {
    const others = values.profiles.filter((p) => p !== profile);

    update({ profiles: selected ? [...others, profile] : others });
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const changes = riskyChanges(stored, values);
    if (changes.length > 0) {
      const confirmed = await confirm({
        title: 'Give MCP clients more access?',
        modalType: ModalType.Warn,
        message: (
          <>
            <p>You are turning on:</p>
            <ul>
              {changes.map((change) => (
                <li key={change}>{change}</li>
              ))}
            </ul>
          </>
        ),
        confirmButton: buildConfirmButton('Turn on', 'danger'),
      });

      if (!confirmed) {
        return;
      }
    }

    mutation.mutate(toSettingsPayload(values), {
      onSuccess() {
        notifySuccess('Success', 'MCP settings saved');
      },
    });
  }
}
