import { FormEvent, useState } from 'react';
import { KeyRound, Plus, Trash2 } from 'lucide-react';

import { notifySuccess } from '@/portainer/services/notifications';
import { mcpEndpointUrl } from '@/react/portainer/account/access-tokens/McpConnectionExample';
import { ConnectedApplicationsDatatable } from '@/react/portainer/mcp-oauth/ConnectedApplicationsDatatable';

import { Widget, WidgetBody, WidgetTitle } from '@@/Widget';
import { SwitchField } from '@@/form-components/SwitchField';
import { FormSectionTitle } from '@@/form-components/FormSectionTitle';
import { Button, LoadingButton } from '@@/buttons';
import { TextTip } from '@@/Tip/TextTip';
import { Code } from '@@/Code';
import { confirm } from '@@/modals/confirm';
import { ModalType } from '@@/modals';
import { buildConfirmButton } from '@@/modals/utils';

import { useSettings, useUpdateSettingsMutation } from '../queries';

import {
  McpOAuthClientValues,
  McpOAuthFormValues,
  isUsablePublicUrl,
  riskyOAuthChanges,
  toOAuthFormValues,
  toOAuthPayload,
  validateOAuth,
} from './mcp-oauth-settings';

const labelClass = 'col-sm-3 col-lg-2';

/**
 * Sign-in to the MCP endpoint with OAuth: the switch, the addresses to give to clients and gateways,
 * which clients are accepted, and every user's connected applications.
 */
export function McpOAuthSettings() {
  const settingsQuery = useSettings();
  const mutation = useUpdateSettingsMutation();

  const stored = toOAuthFormValues(settingsQuery.data?.MCPSettings?.OAuth);
  const [edited, setEdited] = useState<McpOAuthFormValues | null>(null);
  const values = edited || stored;

  const publicUrl = settingsQuery.data?.PublicURL || '';
  const usablePublicUrl = isUsablePublicUrl(publicUrl);
  const mcpEnabled = !!settingsQuery.data?.EnableMCPServer;
  const isDirty = JSON.stringify(values) !== JSON.stringify(stored);
  const problem = validateOAuth(values);
  const issuer = mcpEndpointUrl(publicUrl).replace(/\/api\/mcp$/, '/api/oauth');

  // Nothing here makes sense before the stored settings are known
  if (!settingsQuery.data) {
    return null;
  }

  return (
    <>
      <div className="row">
        <div className="col-sm-12">
          <Widget>
            <WidgetTitle icon={KeyRound} title="Sign-in with OAuth" />
            <WidgetBody>
              <form className="form-horizontal" onSubmit={handleSubmit}>
                <TextTip color="blue">
                  With OAuth a user connects an MCP client by signing in to
                  Portainer in the browser and confirming, instead of copying an
                  access token. Portainer is its own authorization server.
                  Access tokens keep working next to it.
                </TextTip>

                <div className="form-group">
                  <div className="col-sm-12">
                    <SwitchField
                      label="Enable sign-in with OAuth"
                      labelClass={labelClass}
                      name="oauthEnabled"
                      data-cy="mcp-oauth-settings-enabled"
                      checked={values.enabled}
                      disabled={!usablePublicUrl && !values.enabled}
                      onChange={(enabled) => update({ enabled })}
                    />
                    {!usablePublicUrl && (
                      <TextTip color="orange">
                        OAuth needs a public URL that starts with https://
                        (Settings &gt; Authentication). Clients only sign in
                        over HTTPS, and the addresses below are derived from it.
                      </TextTip>
                    )}
                    {usablePublicUrl && !mcpEnabled && values.enabled && (
                      <TextTip color="orange">
                        The MCP endpoint is off, so this has no effect yet.
                      </TextTip>
                    )}
                    {settingsQuery.data.UndeclaredProxy && values.enabled && (
                      <TextTip color="orange">
                        You reach Portainer through a reverse proxy that it was
                        not told about. All MCP clients behind the proxy then
                        share one request limit: one that asks too often keeps
                        the others from renewing their access. Start Portainer
                        with --trusted-proxies and the address of the proxy.
                      </TextTip>
                    )}
                    <p className="text-muted small mt-1">
                      Changing the public URL later disconnects every
                      application: their access is tied to the address of the
                      endpoint. Removing a client or a host below disconnects
                      the applications that depend on it, for good.
                    </p>
                  </div>
                </div>

                {usablePublicUrl && (
                  <div className="form-group">
                    <span className={`${labelClass} control-label text-left`}>
                      Addresses
                    </span>
                    <div className="col-sm-9 col-lg-10">
                      <p className="small mt-1">
                        Users enter the endpoint address shown above in their
                        client. Clients find the authorization server (issuer)
                        on their own:
                      </p>
                      <Code showCopyButton>{issuer}</Code>
                      <p className="text-muted small mt-1">
                        Behind a gateway, clients must reach{' '}
                        <code>/api/mcp</code> and <code>/api/oauth/</code>{' '}
                        without the gateway&apos;s own login, and the addresses
                        that start with <code>/.well-known/oauth-</code> and{' '}
                        <code>/.well-known/openid-configuration</code> at the
                        root of the host must either reach Portainer or answer
                        404. See the gateway guide (docs/gateway.md).
                      </p>
                    </div>
                  </div>
                )}

                <FormSectionTitle>Which clients are accepted</FormSectionTitle>

                <div className="form-group">
                  <label
                    htmlFor="mcp-oauth-document-hosts"
                    className={`${labelClass} control-label text-left`}
                  >
                    Hosts of client documents
                  </label>
                  <div className="col-sm-9 col-lg-10">
                    <textarea
                      id="mcp-oauth-document-hosts"
                      data-cy="mcp-oauth-settings-document-hosts"
                      className="form-control"
                      rows={3}
                      value={values.documentHosts}
                      onChange={(e) =>
                        update({ documentHosts: e.target.value })
                      }
                    />
                    <p className="text-muted small mt-1">
                      One host per line. Clients such as Claude Code and VS Code
                      identify themselves with the address of a document that
                      describes them; Portainer fetches it over HTTPS, from
                      these hosts only. Leave this empty to accept registered
                      clients only, for example when this instance cannot reach
                      the internet.
                    </p>
                  </div>
                </div>

                <div className="form-group">
                  <span className={`${labelClass} control-label text-left`}>
                    Registered clients
                  </span>
                  <div className="col-sm-9 col-lg-10">
                    <p className="text-muted small mt-1">
                      For clients without such a document: register the client
                      here and configure it with the same client ID. Clients
                      cannot register themselves.
                    </p>

                    {values.clients.map((client, index) => (
                      <ClientFields
                        key={index}
                        index={index}
                        client={client}
                        onChange={(change) => updateClient(index, change)}
                        onRemove={() => removeClient(index)}
                      />
                    ))}

                    <Button
                      color="default"
                      icon={Plus}
                      onClick={addClient}
                      data-cy="mcp-oauth-settings-add-client"
                    >
                      Register a client
                    </Button>
                  </div>
                </div>

                {problem && isDirty && (
                  <TextTip color="orange">{problem}</TextTip>
                )}

                <div className="form-group">
                  <div className="col-sm-12">
                    <LoadingButton
                      type="submit"
                      data-cy="mcp-oauth-settings-save-button"
                      disabled={
                        !isDirty || problem !== '' || settingsQuery.isLoading
                      }
                      isLoading={mutation.isLoading}
                      loadingText="Saving..."
                    >
                      Save OAuth settings
                    </LoadingButton>
                  </div>
                </div>
              </form>
            </WidgetBody>
          </Widget>
        </div>
      </div>

      <ConnectedApplicationsDatatable all />
    </>
  );

  function update(change: Partial<McpOAuthFormValues>) {
    setEdited({ ...values, ...change });
  }

  function updateClient(index: number, change: Partial<McpOAuthClientValues>) {
    update({
      clients: values.clients.map((client, i) =>
        i === index ? { ...client, ...change } : client
      ),
    });
  }

  function addClient() {
    update({
      clients: [...values.clients, { id: '', name: '', redirectUris: '' }],
    });
  }

  function removeClient(index: number) {
    update({ clients: values.clients.filter((_, i) => i !== index) });
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const changes = riskyOAuthChanges(stored, values);
    if (changes.length > 0) {
      const confirmed = await confirm({
        title: 'Let more MCP clients connect?',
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

    mutation.mutate(toOAuthPayload(values), {
      onSuccess() {
        setEdited(null);
        notifySuccess('Success', 'OAuth settings saved');
      },
    });
  }
}

function ClientFields({
  index,
  client,
  onChange,
  onRemove,
}: {
  index: number;
  client: McpOAuthClientValues;
  onChange(change: Partial<McpOAuthClientValues>): void;
  onRemove(): void;
}) {
  const prefix = `mcp-oauth-client-${index}`;

  return (
    <fieldset
      className="mb-3 rounded border border-solid border-gray-5 p-3"
      data-cy={prefix}
    >
      <div className="mb-2 grid grid-cols-1 gap-2 md:grid-cols-2">
        <label className="mb-0 font-normal" htmlFor={`${prefix}-id`}>
          Client ID
          <input
            id={`${prefix}-id`}
            className="form-control"
            value={client.id}
            placeholder="my-mcp-client"
            onChange={(e) => onChange({ id: e.target.value })}
          />
        </label>
        <label className="mb-0 font-normal" htmlFor={`${prefix}-name`}>
          Name shown to users
          <input
            id={`${prefix}-name`}
            className="form-control"
            value={client.name}
            placeholder="My MCP client"
            onChange={(e) => onChange({ name: e.target.value })}
          />
        </label>
      </div>
      <label className="mb-0 block font-normal" htmlFor={`${prefix}-redirects`}>
        Redirect URIs, one per line
        <textarea
          id={`${prefix}-redirects`}
          className="form-control"
          rows={2}
          value={client.redirectUris}
          placeholder="http://localhost/callback"
          onChange={(e) => onChange({ redirectUris: e.target.value })}
        />
      </label>
      <p className="text-muted small mt-1">
        Matched exactly. Only the port of an address on localhost may differ: a
        client on the user&apos;s computer listens on a port that is free when
        it starts.
      </p>
      <Button
        color="dangerlight"
        icon={Trash2}
        onClick={onRemove}
        data-cy={`${prefix}-remove`}
      >
        Remove this client
      </Button>
    </fieldset>
  );
}
