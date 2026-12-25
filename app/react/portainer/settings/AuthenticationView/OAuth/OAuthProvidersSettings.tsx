import { ArrowDown, ArrowUp, Edit2, Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';

import {
  InternalAuthPolicy,
  OAuthProvider,
  OAuthProviderKind,
} from '@/react/portainer/settings/types';
import { Team } from '@/react/portainer/users/teams/types';

import { Button } from '@@/buttons';
import { LoadingButton } from '@@/buttons/LoadingButton';
import { FormControl } from '@@/form-components/FormControl';
import { FormSectionTitle } from '@@/form-components/FormSectionTitle';
import { Select } from '@@/form-components/Input';
import { TextTip } from '@@/Tip/TextTip';

import { OAuthProviderForm } from './OAuthProviderForm';
import { kindOptions, newProvider } from './presets';
import { validateProviders, validatePublicURL } from './validation';

export interface Props {
  providers?: OAuthProvider[];
  /** The providers as they are stored, to tell what an edit changes */
  savedProviders?: OAuthProvider[];
  /** The public URL of Portainer, when configured: the redirect URL of a new provider */
  publicUrl?: string;
  policy?: InternalAuthPolicy;
  teams?: Team[];
  onChange(providers: OAuthProvider[]): void;
  onChangePolicy(policy: InternalAuthPolicy): void;
  onSaveSettings(): void;
  isLoading: boolean;
}

const policyOptions = [
  {
    value: InternalAuthPolicy.Everyone,
    label: 'Every user who has a password',
  },
  { value: InternalAuthPolicy.Admins, label: 'Administrators only' },
  {
    value: InternalAuthPolicy.Nobody,
    label: 'Nobody (except the initial administrator)',
  },
] as const;

export function OAuthProvidersSettings({
  providers = [],
  savedProviders = [],
  publicUrl = '',
  policy = InternalAuthPolicy.Nobody,
  teams = [],
  onChange,
  onChangePolicy,
  onSaveSettings,
  isLoading,
}: Props) {
  // index of the provider whose form is open
  const [editing, setEditing] = useState<number | undefined>();

  const errors = validateProviders(providers);
  const hasErrors =
    errors.some((e) => Object.keys(e).length > 0) ||
    !!validatePublicURL(publicUrl);

  return (
    <>
      <FormSectionTitle>Internal authentication</FormSectionTitle>

      <FormControl
        label="Username and password login"
        inputId="internal_auth_policy"
        tooltip="Who may still sign in with a Portainer username and password while OAuth is the authentication method."
      >
        <Select
          id="internal_auth_policy"
          data-cy="internal-auth-policy-select"
          value={policy}
          options={policyOptions}
          onChange={(e) => onChangePolicy(e.target.value as InternalAuthPolicy)}
        />
      </FormControl>

      <div className="form-group">
        <div className="col-sm-12">
          <TextTip color="blue">
            The initial administrator can always sign in with its password, so
            that a misconfigured or unreachable provider does not lock you out.
          </TextTip>
        </div>
      </div>

      <FormSectionTitle>OAuth providers</FormSectionTitle>

      {providers.length === 0 && (
        <div className="form-group">
          <div className="col-sm-12 text-muted small">
            No provider is configured. Add one to show its button on the login
            screen.
          </div>
        </div>
      )}

      {providers.map((provider, index) => (
        <div
          // a new provider has no identifier yet
          key={provider.ID || `new-${index}`}
          className="form-group"
          data-cy={`oauth-provider-${index}`}
        >
          <div className="col-sm-12">
            <div className="flex items-center gap-2 rounded border border-solid border-gray-5 p-2 th-dark:border-gray-neutral-8">
              <span className="flex-1">
                <strong>{provider.Name || 'New provider'}</strong>
                <span className="text-muted small ml-2">
                  {kindLabel(provider.Kind)}
                </span>
                {provider.AutoLogin && (
                  <span className="text-muted small ml-2">
                    automatic sign-in
                  </span>
                )}
                {Object.keys(errors[index]).length > 0 && (
                  <span className="text-danger small ml-2">incomplete</span>
                )}
              </span>
              <Button
                color="light"
                size="xsmall"
                icon={ArrowUp}
                disabled={index === 0}
                title={`Move ${provider.Name} up`}
                data-cy={`oauth-provider-up-${index}`}
                onClick={() => move(index, index - 1)}
              />
              <Button
                color="light"
                size="xsmall"
                icon={ArrowDown}
                disabled={index === providers.length - 1}
                title={`Move ${provider.Name} down`}
                data-cy={`oauth-provider-down-${index}`}
                onClick={() => move(index, index + 1)}
              />
              <Button
                color="light"
                size="xsmall"
                icon={Edit2}
                data-cy={`oauth-provider-edit-${index}`}
                onClick={() =>
                  setEditing(editing === index ? undefined : index)
                }
              >
                {editing === index ? 'Close' : 'Edit'}
              </Button>
              <Button
                color="dangerlight"
                size="xsmall"
                icon={Trash2}
                data-cy={`oauth-provider-remove-${index}`}
                onClick={() => remove(index)}
              >
                Remove
              </Button>
            </div>
          </div>

          {editing === index && (
            <div className="col-sm-12 mt-4">
              <OAuthProviderForm
                index={index}
                provider={provider}
                saved={
                  provider.ID
                    ? savedProviders.find((saved) => saved.ID === provider.ID)
                    : undefined
                }
                errors={errors[index]}
                teams={teams}
                onChange={(value) => change(index, value)}
              />
            </div>
          )}
        </div>
      ))}

      <div className="form-group">
        <div className="col-sm-12 flex flex-wrap gap-2">
          {kindOptions.map((kind) => (
            <Button
              key={kind.value}
              color="default"
              size="small"
              icon={Plus}
              className="!ml-0"
              data-cy={`oauth-provider-add-${kind.value}`}
              onClick={() => add(kind.value)}
            >
              Add {kind.label}
            </Button>
          ))}
        </div>
      </div>

      <FormSectionTitle>Actions</FormSectionTitle>
      <div className="form-group">
        <div className="col-sm-12">
          <LoadingButton
            loadingText="Saving..."
            data-cy="save-auth-settings-button"
            isLoading={isLoading}
            disabled={hasErrors}
            onClick={() => onSaveSettings()}
          >
            Save settings
          </LoadingButton>
        </div>
      </div>
    </>
  );

  function change(index: number, value: OAuthProvider) {
    onChange(
      providers.map((provider, i) => {
        if (i === index) {
          return value;
        }

        // the login screen can only go to one provider by itself
        return value.AutoLogin && provider.AutoLogin
          ? { ...provider, AutoLogin: false }
          : provider;
      })
    );
  }

  function add(kind: OAuthProviderKind) {
    onChange([...providers, newProvider(kind, publicUrl)]);
    setEditing(providers.length);
  }

  function remove(index: number) {
    onChange(providers.filter((_, i) => i !== index));
    setEditing(undefined);
  }

  function move(from: number, to: number) {
    const moved = [...providers];
    [moved[from], moved[to]] = [moved[to], moved[from]];
    onChange(moved);

    if (editing === from) {
      setEditing(to);
    } else if (editing === to) {
      setEditing(from);
    }
  }
}

function kindLabel(kind: OAuthProviderKind) {
  return kindOptions.find((option) => option.value === kind)?.label || kind;
}
