import {
  OAuthProvider,
  OAuthProviderKind,
  OAuthUserMatch,
} from '@/react/portainer/settings/types';
import { Team } from '@/react/portainer/users/teams/types';

import { FormControl } from '@@/form-components/FormControl';
import { Input, Select } from '@@/form-components/Input';
import { SwitchField } from '@@/form-components/SwitchField';
import { TextTip } from '@@/Tip/TextTip';

import { AuthStyleField } from './AuthStyleField';
import {
  kindOptions,
  microsoftPreset,
  microsoftTenant,
  MICROSOFT_TENANT_PLACEHOLDER,
  presets,
} from './presets';
import {
  dropsIdentityLinks,
  isOIDC,
  isPublicProvider,
  parseDomains,
  parseOrganizations,
  ProviderErrors,
} from './validation';

interface Props {
  /** Makes the ids of the inputs unique when several forms are on the page */
  index: number;
  provider: OAuthProvider;
  /** The provider as it is stored, when it is; undefined for a provider that was never saved */
  saved?: OAuthProvider;
  errors: ProviderErrors;
  teams: Team[];
  onChange(provider: OAuthProvider): void;
}

const matchOptions = [
  {
    value: OAuthUserMatch.None,
    label: 'Never (a first login creates a user, or is refused)',
  },
  {
    value: OAuthUserMatch.VerifiedEmail,
    label: 'User named after the verified e-mail address',
  },
  {
    value: OAuthUserMatch.Username,
    label: 'User named after the user identifier (trusts the provider)',
  },
] as const;

export function OAuthProviderForm({
  index,
  provider,
  saved,
  errors,
  teams,
  onChange,
}: Props) {
  const isGitHub = provider.Kind === OAuthProviderKind.GitHub;
  const isMicrosoft = provider.Kind === OAuthProviderKind.Microsoft;

  return (
    <div data-cy={`oauth-provider-form-${index}`}>
      {dropsIdentityLinks(provider, saved) && (
        <div className="form-group">
          <div className="col-sm-12">
            <TextTip color="orange">
              This edit changes what identifies an account at this provider
              (provider type, issuer, or for a provider without issuer the user
              identifier or the host of the resource URL). Saving it removes the
              links between its accounts and Portainer users: each user is
              linked again at their next login, according to &quot;Attach to an
              existing user&quot;.
            </TextTip>
          </div>
        </div>
      )}

      <FormControl label="Provider" inputId={id('kind')}>
        <Select
          id={id('kind')}
          data-cy={`oauth-provider-kind-${index}`}
          value={provider.Kind}
          options={kindOptions}
          onChange={(e) => onChangeKind(e.target.value as OAuthProviderKind)}
        />
      </FormControl>

      <FormControl
        label="Name"
        inputId={id('name')}
        tooltip="Shown on the button of the login screen."
        errors={errors.Name}
        required
      >
        <Input
          id={id('name')}
          data-cy={`oauth-provider-name-${index}`}
          value={provider.Name}
          onChange={(e) => update({ Name: e.target.value })}
        />
      </FormControl>

      {isMicrosoft && (
        <FormControl
          label="Tenant ID"
          inputId={id('tenant')}
          tooltip="ID of the Azure Directory you wish to authenticate against. Also known as the Directory ID."
          errors={errors.Issuer}
          required
        >
          <Input
            id={id('tenant')}
            data-cy={`oauth-provider-tenant-${index}`}
            value={microsoftTenant(provider)}
            placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
            onChange={(e) =>
              update({
                ...microsoftPreset(
                  e.target.value.trim() || MICROSOFT_TENANT_PLACEHOLDER
                ),
                Name: provider.Name,
              })
            }
          />
        </FormControl>
      )}

      <FormControl
        label="Client ID"
        inputId={id('client_id')}
        tooltip="Public identifier of the OAuth application."
        errors={errors.ClientID}
        required
      >
        <Input
          id={id('client_id')}
          data-cy={`oauth-provider-client-id-${index}`}
          value={provider.ClientID}
          onChange={(e) => update({ ClientID: e.target.value })}
        />
      </FormControl>

      <FormControl
        label="Client secret"
        inputId={id('client_secret')}
        tooltip="The secret is never displayed. Leave it empty to keep the one that is stored."
      >
        <Input
          id={id('client_secret')}
          data-cy={`oauth-provider-client-secret-${index}`}
          type="password"
          autoComplete="new-password"
          value={provider.ClientSecret || ''}
          placeholder={provider.ID ? '*******' : ''}
          onChange={(e) => update({ ClientSecret: e.target.value })}
        />
      </FormControl>

      {!isGitHub && !isMicrosoft && (
        <FormControl
          label="Issuer"
          inputId={id('issuer')}
          tooltip="OpenID Connect issuer. When set, the ID token is verified against the keys the issuer publishes (signature, issuer, audience, expiry and nonce). Without issuer the identity is read from the resource URL."
          errors={errors.Issuer}
          required={provider.Kind === OAuthProviderKind.Google}
        >
          <Input
            id={id('issuer')}
            data-cy={`oauth-provider-issuer-${index}`}
            value={provider.Issuer}
            placeholder="https://sso.example.com"
            onChange={(e) => update({ Issuer: e.target.value.trim() })}
          />
        </FormControl>
      )}

      <FormControl
        label="Authorization URL"
        inputId={id('authorization_uri')}
        tooltip="URL used to authenticate against the OAuth provider. Will redirect the user to the OAuth provider login view."
        errors={errors.AuthorizationURI}
        required
      >
        <Input
          id={id('authorization_uri')}
          data-cy={`oauth-provider-authorization-uri-${index}`}
          value={provider.AuthorizationURI}
          onChange={(e) => update({ AuthorizationURI: e.target.value })}
        />
      </FormControl>

      <FormControl
        label="Access token URL"
        inputId={id('access_token_uri')}
        tooltip="URL used by Portainer to exchange a valid OAuth authentication code for an access token."
        errors={errors.AccessTokenURI}
        required
      >
        <Input
          id={id('access_token_uri')}
          data-cy={`oauth-provider-access-token-uri-${index}`}
          value={provider.AccessTokenURI}
          onChange={(e) => update({ AccessTokenURI: e.target.value })}
        />
      </FormControl>

      <FormControl
        label="Resource URL"
        inputId={id('resource_uri')}
        tooltip={
          isGitHub
            ? 'URL of the GitHub user API. The verified primary e-mail address is read from its /emails resource.'
            : 'URL used by Portainer to retrieve information about the authenticated user. Optional when an issuer is set.'
        }
        errors={errors.ResourceURI}
        required={!isOIDC(provider)}
      >
        <Input
          id={id('resource_uri')}
          data-cy={`oauth-provider-resource-uri-${index}`}
          value={provider.ResourceURI}
          onChange={(e) => update({ ResourceURI: e.target.value })}
        />
      </FormControl>

      <FormControl
        label="Redirect URL"
        inputId={id('redirect_uri')}
        tooltip="URL used by the OAuth provider to redirect the user after successful authentication. Should be set to your Portainer URL, and registered at the provider."
        errors={errors.RedirectURI}
        required
      >
        <Input
          id={id('redirect_uri')}
          data-cy={`oauth-provider-redirect-uri-${index}`}
          value={provider.RedirectURI}
          onChange={(e) => update({ RedirectURI: e.target.value })}
        />
      </FormControl>

      <FormControl
        label="Logout URL"
        inputId={id('logout_uri')}
        tooltip="URL used by Portainer to redirect the user to the OAuth provider in order to log the user out of the identity provider session."
        errors={errors.LogoutURI}
      >
        <Input
          id={id('logout_uri')}
          data-cy={`oauth-provider-logout-uri-${index}`}
          value={provider.LogoutURI}
          onChange={(e) => update({ LogoutURI: e.target.value })}
        />
      </FormControl>

      <FormControl
        label="User identifier"
        inputId={id('user_identifier')}
        tooltip="Claim used by Portainer as the username of a user it creates. The account itself is recognised by its identifier at the provider, not by this name."
        errors={errors.UserIdentifier}
        required
      >
        <Input
          id={id('user_identifier')}
          data-cy={`oauth-provider-user-identifier-${index}`}
          value={provider.UserIdentifier}
          onChange={(e) => update({ UserIdentifier: e.target.value })}
        />
      </FormControl>

      <FormControl
        label="Scopes"
        inputId={id('scopes')}
        tooltip="Scopes required by the OAuth provider to retrieve information about the authenticated user, separated by spaces."
      >
        <Input
          id={id('scopes')}
          data-cy={`oauth-provider-scopes-${index}`}
          value={provider.Scopes}
          onChange={(e) => update({ Scopes: e.target.value })}
        />
      </FormControl>

      <AuthStyleField
        value={provider.AuthStyle}
        onChange={(AuthStyle) => update({ AuthStyle })}
      />

      <div className="form-group">
        <div className="col-sm-12">
          <SwitchField
            label="Use SSO"
            tooltip="When using SSO the OAuth provider is not forced to prompt for credentials."
            name={id('sso')}
            data-cy={`oauth-provider-sso-${index}`}
            checked={provider.SSO}
            onChange={(SSO) => update({ SSO })}
          />
        </div>
      </div>

      <div className="form-group">
        <div className="col-sm-12">
          <SwitchField
            label="Automatic sign-in"
            tooltip="The login screen goes to this provider at once, without a click: a user who already has a session at the provider, for instance from the gateway in front of Portainer, enters directly. Only one provider can be used this way. The login screen stays reachable by adding ?auto_login=false to its address, and is shown after a logout or a failed login."
            name={id('auto_login')}
            data-cy={`oauth-provider-auto-login-${index}`}
            checked={!!provider.AutoLogin}
            onChange={(AutoLogin) => update({ AutoLogin })}
          />
        </div>
      </div>

      <div className="form-group">
        <div className="col-sm-12">
          <SwitchField
            label="Automatic user provisioning"
            tooltip="With automatic user provisioning enabled, Portainer will create user(s) automatically with the standard user role. If disabled, users must be created beforehand in Portainer in order to login."
            name={id('auto_create')}
            data-cy={`oauth-provider-auto-create-${index}`}
            checked={provider.OAuthAutoCreateUsers}
            onChange={(OAuthAutoCreateUsers) =>
              update({ OAuthAutoCreateUsers })
            }
          />
        </div>
      </div>

      {provider.OAuthAutoCreateUsers && (
        <div className="form-group">
          <div className="col-sm-12">
            <SwitchField
              label="New users need approval"
              tooltip="A user that automatic user provisioning creates cannot sign in until an administrator approves it in the list of users. Users that already exist are not affected."
              name={id('require_approval')}
              data-cy={`oauth-provider-require-approval-${index}`}
              checked={!!provider.RequireApproval}
              onChange={(RequireApproval) => update({ RequireApproval })}
            />
          </div>
        </div>
      )}

      {provider.OAuthAutoCreateUsers && (
        <FormControl
          label="Default team"
          inputId={id('default_team')}
          tooltip="The users created automatically can be added to a default team."
        >
          <Select
            id={id('default_team')}
            data-cy={`oauth-provider-default-team-${index}`}
            value={provider.DefaultTeamID || 0}
            options={[
              { value: 0, label: 'No team' },
              ...teams.map((team) => ({ value: team.Id, label: team.Name })),
            ]}
            onChange={(e) =>
              update({ DefaultTeamID: parseInt(e.target.value, 10) })
            }
          />
        </FormControl>
      )}

      <FormControl
        label="Attach to an existing user"
        inputId={id('existing_user_match')}
        tooltip="What a first login through this provider may be attached to. Only a user that no provider account is linked to yet can be attached. Once attached, the account at the provider and the Portainer user stay linked, whatever their names become."
        errors={errors.ExistingUserMatch}
      >
        <Select
          id={id('existing_user_match')}
          data-cy={`oauth-provider-existing-user-match-${index}`}
          value={provider.ExistingUserMatch}
          options={matchOptions}
          onChange={(e) =>
            update({ ExistingUserMatch: e.target.value as OAuthUserMatch })
          }
        />
      </FormControl>

      {provider.ExistingUserMatch === OAuthUserMatch.Username && (
        <div className="form-group">
          <div className="col-sm-12">
            <TextTip color="orange">
              Anyone who can obtain a given name at this provider signs in as
              the Portainer user of that name
              {provider.Kind === OAuthProviderKind.Custom
                ? ', administrators included. Only use it with a provider that you control.'
                : '. Administrators are never attached this way.'}
            </TextTip>
          </div>
        </div>
      )}

      {isMicrosoft && (
        <div className="form-group">
          <div className="col-sm-12">
            <TextTip color="blue">
              Who can sign in is decided by the tenant: only its accounts pass.
              Microsoft does not say whether an e-mail address is verified, so
              allowed e-mail domains and matching by verified e-mail are not
              available for this provider.
            </TextTip>
          </div>
        </div>
      )}

      {isPublicProvider(provider) && (
        <div className="form-group">
          <div className="col-sm-12">
            <TextTip color="orange">
              Anyone can create an account at this provider. Automatic user
              provisioning therefore requires at least one allowed{' '}
              {isGitHub ? 'organization or e-mail domain' : 'e-mail domain'}.
            </TextTip>
          </div>
        </div>
      )}

      {isGitHub && (
        <>
          <FormControl
            label="Allowed organizations"
            inputId={id('allowed_organizations')}
            tooltip="When set, only active members of one of these GitHub organizations or teams may sign in. Write a team as organization/team, with the name the team has in its address. Separate the entries with spaces or commas."
            errors={errors.AllowedGitHubOrganizations}
          >
            <Input
              id={id('allowed_organizations')}
              data-cy={`oauth-provider-allowed-organizations-${index}`}
              defaultValue={provider.AllowedGitHubOrganizations.join(', ')}
              placeholder="my-company, my-company/platform"
              onChange={(e) =>
                update({
                  AllowedGitHubOrganizations: parseOrganizations(
                    e.target.value
                  ),
                })
              }
            />
          </FormControl>

          {provider.AllowedGitHubOrganizations.length > 0 && (
            <div className="form-group">
              <div className="col-sm-12">
                <TextTip color="blue">
                  Portainer asks GitHub at every sign-in and also requests the
                  read:org scope. An owner of the organization may have to
                  approve the OAuth app first: until then GitHub does not
                  confirm the membership and the sign-in is refused. When e-mail
                  domains are set as well, both must match.
                </TextTip>
              </div>
            </div>
          )}
        </>
      )}

      <FormControl
        label="Allowed e-mail domains"
        inputId={id('allowed_domains')}
        tooltip="When set, only accounts with a verified e-mail address in one of these domains may sign in. Separate the domains with spaces or commas."
        errors={errors.AllowedEmailDomains}
      >
        <Input
          id={id('allowed_domains')}
          data-cy={`oauth-provider-allowed-domains-${index}`}
          defaultValue={provider.AllowedEmailDomains.join(', ')}
          placeholder="example.com, example.org"
          onChange={(e) =>
            update({ AllowedEmailDomains: parseDomains(e.target.value) })
          }
        />
      </FormControl>
    </div>
  );

  function id(name: string) {
    return `oauth_provider_${index}_${name}`;
  }

  function update(values: Partial<OAuthProvider>) {
    onChange({ ...provider, ...values });
  }

  function onChangeKind(kind: OAuthProviderKind) {
    // the name is kept when the administrator chose one
    const keepName =
      provider.Name && provider.Name !== presets[provider.Kind].Name;

    update({
      ...presets[kind],
      Kind: kind,
      Name: keepName ? provider.Name : presets[kind].Name,
      // the field is only shown for GitHub, and the server refuses it for the others
      AllowedGitHubOrganizations:
        kind === OAuthProviderKind.GitHub
          ? provider.AllowedGitHubOrganizations
          : [],
    });
  }
}
