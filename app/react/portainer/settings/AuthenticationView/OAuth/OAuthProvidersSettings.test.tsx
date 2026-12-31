import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import {
  InternalAuthPolicy,
  OAuthProvider,
  OAuthProviderKind,
} from '@/react/portainer/settings/types';

import { OAuthProvidersSettings } from './OAuthProvidersSettings';
import { newProvider } from './presets';

function google(values: Partial<OAuthProvider> = {}): OAuthProvider {
  return {
    ...newProvider(OAuthProviderKind.Google),
    ID: 'google-3f9a1c',
    ClientID: 'google-client',
    ...values,
  };
}

function github(values: Partial<OAuthProvider> = {}): OAuthProvider {
  return {
    ...newProvider(OAuthProviderKind.GitHub),
    ID: 'github-0a1b2c',
    ClientID: 'github-client',
    ...values,
  };
}

// Holds the list like the settings view does, so that the form reacts to its own changes
function Harness({
  initial,
  saved,
  publicUrl,
  onChange = () => {},
  onChangePolicy = () => {},
  onSaveSettings = () => {},
}: {
  initial: OAuthProvider[];
  saved?: OAuthProvider[];
  publicUrl?: string;
  onChange?(providers: OAuthProvider[]): void;
  onChangePolicy?(policy: InternalAuthPolicy): void;
  onSaveSettings?(): void;
}) {
  const [providers, setProviders] = useState(initial);
  const [policy, setPolicy] = useState<InternalAuthPolicy>(
    InternalAuthPolicy.Nobody
  );

  return (
    <OAuthProvidersSettings
      providers={providers}
      savedProviders={saved}
      publicUrl={publicUrl}
      policy={policy}
      teams={[{ Id: 3, Name: 'devs' }]}
      isLoading={false}
      onSaveSettings={onSaveSettings}
      onChange={(value) => {
        setProviders(value);
        onChange(value);
      }}
      onChangePolicy={(value) => {
        setPolicy(value);
        onChangePolicy(value);
      }}
    />
  );
}

describe('OAuthProvidersSettings', () => {
  it('lists the providers and lets the settings be saved when they are valid', () => {
    render(<Harness initial={[google(), github()]} />);

    expect(screen.getByTestId('oauth-provider-0')).toHaveTextContent('Google');
    expect(screen.getByTestId('oauth-provider-1')).toHaveTextContent('GitHub');
    expect(screen.queryByText('incomplete')).not.toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: /save settings/i })
    ).toBeEnabled();
  });

  it('adds a Google provider from its preset, without the BE lock, and blocks saving until it is complete', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    render(<Harness initial={[]} onChange={onChange} />);

    await user.click(screen.getByRole('button', { name: /add google/i }));

    const added: OAuthProvider = onChange.mock.calls[0][0][0];
    expect(added.Kind).toBe('google');
    expect(added.Issuer).toBe('https://accounts.google.com');
    expect(added.ID).toBe('');

    // the form opens on the new provider and says what is missing
    expect(screen.getByLabelText(/authorization url/i)).toHaveValue(
      'https://accounts.google.com/o/oauth2/v2/auth'
    );
    expect(screen.getByText('A client ID is required.')).toBeVisible();
    expect(
      screen.getByRole('button', { name: /save settings/i })
    ).toBeDisabled();

    await user.type(
      screen.getByTestId('oauth-provider-client-id-0'),
      'my-client'
    );

    expect(
      screen.queryByText('A client ID is required.')
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: /save settings/i })
    ).toBeEnabled();
  });

  it('shows the validation error of a field that is emptied', async () => {
    const user = userEvent.setup();

    render(<Harness initial={[google()]} />);

    await user.click(screen.getByRole('button', { name: /edit/i }));
    await user.clear(screen.getByLabelText(/authorization url/i));

    expect(
      screen.getByText(/A valid authorization URL is required\./)
    ).toBeVisible();
    expect(screen.getByText('incomplete')).toBeVisible();
    expect(
      screen.getByRole('button', { name: /save settings/i })
    ).toBeDisabled();
  });

  it('never displays a stored secret and sends none unless one is typed', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    render(
      <Harness initial={[google({ ClientSecret: '' })]} onChange={onChange} />
    );

    await user.click(screen.getByRole('button', { name: /edit/i }));

    const secret = screen.getByLabelText(/client secret/i);
    expect(secret).toHaveValue('');
    expect(secret).toHaveAttribute('type', 'password');

    await user.type(screen.getByLabelText(/^name/i), '!');
    expect(onChange.mock.lastCall?.[0][0].ClientSecret).toBe('');
  });

  it('reorders and removes providers', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    render(<Harness initial={[google(), github()]} onChange={onChange} />);

    await user.click(screen.getByRole('button', { name: /move github up/i }));
    expect(onChange.mock.lastCall?.[0].map((p: OAuthProvider) => p.ID)).toEqual(
      ['github-0a1b2c', 'google-3f9a1c']
    );

    await user.click(
      within(screen.getByTestId('oauth-provider-0')).getByRole('button', {
        name: /remove/i,
      })
    );
    expect(onChange.mock.lastCall?.[0].map((p: OAuthProvider) => p.ID)).toEqual(
      ['google-3f9a1c']
    );
  });

  it('changes the internal login policy', async () => {
    const user = userEvent.setup();
    const onChangePolicy = vi.fn();

    render(<Harness initial={[]} onChangePolicy={onChangePolicy} />);

    const select = screen.getByLabelText(/username and password login/i);
    expect(select).toHaveValue('nobody');

    await user.selectOptions(select, 'everyone');
    expect(onChangePolicy).toHaveBeenCalledWith('everyone');
  });

  it('explains what stops Google from provisioning users without allowed e-mail domains', async () => {
    const user = userEvent.setup();

    render(<Harness initial={[google()]} />);

    await user.click(screen.getByRole('button', { name: /edit/i }));
    expect(
      screen.getByText(/anyone can create an account at this provider/i)
    ).toBeVisible();

    await user.click(
      screen.getByRole('checkbox', { name: /automatic user provisioning/i })
    );

    expect(
      screen.getByText(/would create a user for any account in the world/i)
    ).toBeVisible();
    expect(
      screen.getByRole('button', { name: /save settings/i })
    ).toBeDisabled();

    await user.type(
      screen.getByTestId('oauth-provider-allowed-domains-0'),
      'example.com'
    );

    expect(
      screen.getByRole('button', { name: /save settings/i })
    ).toBeEnabled();
  });

  it('warns that the users of a saved provider are unlinked only when an edit changes what identifies them', async () => {
    const user = userEvent.setup();
    const saved = [google(), github()];

    render(<Harness initial={saved} saved={saved} />);

    await user.click(
      within(screen.getByTestId('oauth-provider-0')).getByRole('button', {
        name: /edit/i,
      })
    );

    const warning = /saving it removes the links/i;
    expect(screen.queryByText(warning)).not.toBeInTheDocument();

    // a name is not what identifies an account
    await user.type(screen.getByTestId('oauth-provider-name-0'), ' Workspace');
    expect(screen.queryByText(warning)).not.toBeInTheDocument();

    // the issuer is
    await user.type(screen.getByTestId('oauth-provider-issuer-0'), '/other');
    expect(screen.getByText(warning)).toBeVisible();

    // and the warning goes when the edit is undone
    await user.clear(screen.getByTestId('oauth-provider-issuer-0'));
    await user.type(
      screen.getByTestId('oauth-provider-issuer-0'),
      'https://accounts.google.com'
    );
    expect(screen.queryByText(warning)).not.toBeInTheDocument();
  });

  it('does not warn about links for a provider that was never saved', async () => {
    const user = userEvent.setup();

    render(<Harness initial={[]} saved={[]} />);

    await user.click(screen.getByRole('button', { name: /add custom/i }));
    await user.type(
      screen.getByTestId('oauth-provider-issuer-0'),
      'https://sso.example.com'
    );

    expect(
      screen.queryByText(/saving it removes the links/i)
    ).not.toBeInTheDocument();
  });

  it('lets one provider only be used for automatic sign-in', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    render(
      <Harness
        initial={[google({ AutoLogin: true }), github()]}
        onChange={onChange}
      />
    );

    expect(screen.getByTestId('oauth-provider-0')).toHaveTextContent(
      'automatic sign-in'
    );

    await user.click(
      within(screen.getByTestId('oauth-provider-1')).getByRole('button', {
        name: /edit/i,
      })
    );
    await user.click(
      screen.getByRole('checkbox', { name: /automatic sign-in/i })
    );

    expect(
      onChange.mock.lastCall?.[0].map((p: OAuthProvider) => p.AutoLogin)
    ).toEqual([false, true]);
  });

  it('proposes the public URL as redirect URL of a new provider', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    render(
      <Harness
        initial={[]}
        onChange={onChange}
        publicUrl="https://gateway.example.com/portainer"
      />
    );

    await user.click(screen.getByRole('button', { name: /add github/i }));

    expect(onChange.mock.lastCall?.[0][0].RedirectURI).toBe(
      'https://gateway.example.com/portainer/'
    );
  });

  it('warns when existing users are matched by user identifier', async () => {
    const user = userEvent.setup();

    render(<Harness initial={[google()]} />);

    await user.click(screen.getByRole('button', { name: /edit/i }));
    expect(screen.getByLabelText(/attach to an existing user/i)).toHaveValue(
      'none'
    );

    await user.selectOptions(
      screen.getByLabelText(/attach to an existing user/i),
      'username'
    );

    expect(
      screen.getByText(/administrators are never attached this way/i)
    ).toBeVisible();
    // anyone can have an account at Google
    expect(
      screen.getByRole('button', { name: /save settings/i })
    ).toBeDisabled();

    await user.type(
      screen.getByTestId('oauth-provider-allowed-domains-0'),
      'example.com'
    );
    expect(
      screen.getByRole('button', { name: /save settings/i })
    ).toBeEnabled();
  });

  it('warns that a custom provider matches administrators by user identifier too', async () => {
    const user = userEvent.setup();

    render(
      <Harness
        initial={[
          google({
            Kind: OAuthProviderKind.Custom,
            ExistingUserMatch: 'username',
          }),
        ]}
      />
    );

    await user.click(screen.getByRole('button', { name: /edit/i }));
    expect(
      screen.getByText(/only use it with a provider that you control/i)
    ).toBeVisible();
  });
});
