import { useCurrentStateAndParams } from '@uirouter/react';
import { useState } from 'react';
import { Plug } from 'lucide-react';

import { Widget } from '@@/Widget';
import { Alert } from '@@/Alert';
import { Button, LoadingButton } from '@@/buttons';
import { Checkbox } from '@@/form-components/Checkbox';

import { useConsentRequest } from '../queries/useConsentRequest';
import { useDecideConsent } from '../queries/useDecideConsent';
import { ConsentRequest } from '../types';

import { leaveTo } from './leave';

/**
 * Where a signed-in user decides whether an MCP client may act for them. The page is reached from the
 * authorization endpoint with the request sealed in its address; a visitor without session goes through
 * the login first and comes back here.
 */
export function ConsentView() {
  const {
    params: { request = '' },
  } = useCurrentStateAndParams();

  const query = useConsentRequest(request);

  return (
    <div className="mx-auto mt-10 max-w-3xl px-4">
      <Widget>
        <Widget.Title icon={Plug} title="Connect an application" />
        <Widget.Body>
          {request === '' || query.isError ? (
            <Alert color="error" title="This request cannot be used">
              The authorization request is missing, has expired, was already
              answered or was opened by another user. Go back to the application
              and start connecting again.
            </Alert>
          ) : null}

          {query.isLoading && request !== '' && (
            <p className="text-muted">Loading the request...</p>
          )}

          {query.data && <ConsentForm request={request} consent={query.data} />}
        </Widget.Body>
      </Widget>
    </div>
  );
}

function ConsentForm({
  request,
  consent,
}: {
  request: string;
  consent: ConsentRequest;
}) {
  // Changes are never allowed unless the user ticks the box
  const [write, setWrite] = useState(false);
  const mutation = useDecideConsent();
  const canWrite = consent.WriteRequested && consent.WriteAvailable;

  return (
    <div className="flex flex-col gap-4" data-cy="mcp-oauth-consent">
      <p className="text-base">
        <strong data-cy="mcp-oauth-consent-client">{consent.ClientName}</strong>{' '}
        asks to use Portainer as <strong>{consent.Username}</strong>, through
        the MCP endpoint.
      </p>

      <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2">
        <dt className="text-muted">Identifies itself as</dt>
        <dd className="break-all">
          {consent.ClientID}
          <div className="text-muted small">
            {consent.ClientKind === 'registered'
              ? 'Registered by an administrator of this Portainer.'
              : 'The application describes itself in a document at this address. Portainer has checked the address, not who runs the application.'}
          </div>
        </dd>

        <dt className="text-muted">After your answer, your browser goes to</dt>
        <dd className="break-all">
          <strong data-cy="mcp-oauth-consent-redirect">
            {consent.RedirectHost}
          </strong>
        </dd>

        <dt className="text-muted">Access to</dt>
        <dd className="break-all">{consent.Resource}</dd>
      </dl>

      {consent.LoopbackOnly && (
        <Alert color="warn" title="An application on this computer">
          This application receives its access on this computer. Any program
          running here can present itself under this name. Continue only if you
          started this connection yourself, just now.
        </Alert>
      )}

      <div>
        <p>
          The application will be able to <strong>read</strong> what you can
          read in Portainer: environments, containers, stacks, their
          configuration and logs.
        </p>

        <div className="mt-2">
          <Checkbox
            id="mcp-oauth-consent-write"
            data-cy="mcp-oauth-consent-write"
            label="Also allow this application to make changes"
            checked={write}
            disabled={!canWrite}
            onChange={(e) => setWrite(e.target.checked)}
          />
          <p className="text-muted small mt-1">{writeHint(consent)}</p>
        </div>
      </div>

      <p className="text-muted small">
        The application stays connected for up to 90 days, or until you
        disconnect it under My account, Connected applications. It never gets
        more access than you have.
      </p>

      {mutation.isError && (
        <Alert color="error" title="The answer could not be recorded">
          The request has expired or was already answered. Go back to the
          application and start connecting again.
        </Alert>
      )}

      <div className="flex gap-2">
        <LoadingButton
          isLoading={mutation.isLoading && mutation.variables?.approve === true}
          disabled={mutation.isLoading || mutation.isSuccess}
          loadingText="Connecting..."
          onClick={() => decide(true)}
          data-cy="mcp-oauth-consent-approve"
        >
          Connect
        </LoadingButton>
        <Button
          color="default"
          disabled={mutation.isLoading || mutation.isSuccess}
          onClick={() => decide(false)}
          data-cy="mcp-oauth-consent-refuse"
        >
          Refuse
        </Button>
      </div>
    </div>
  );

  function decide(approve: boolean) {
    mutation.mutate(
      { request, approve, write: approve && write && canWrite },
      { onSuccess: (redirectUrl) => leaveTo(redirectUrl) }
    );
  }
}

function writeHint(consent: ConsentRequest) {
  if (!consent.WriteRequested) {
    return 'The application did not ask to make changes.';
  }

  if (!consent.WriteAvailable) {
    return 'Changes through the MCP endpoint are switched off in the settings of this Portainer.';
  }

  return 'Deploying, updating and removing what you can change yourself. Leave this unticked unless you need it.';
}
