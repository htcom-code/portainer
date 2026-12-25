import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import {
  OAuthProviderKind,
  PublicOAuthProvider,
} from '@/react/portainer/settings/types';

import { OAuthLoginButtons } from './OAuthLoginButtons';

const providers: PublicOAuthProvider[] = [
  {
    ID: 'google-3f9a1c',
    Name: 'Google',
    Kind: OAuthProviderKind.Google,
    LoginURL: 'api/auth/oauth/login?provider=google-3f9a1c',
    LogoutURI: '',
  },
  {
    ID: 'github-0a1b2c',
    Name: 'GitHub',
    Kind: OAuthProviderKind.GitHub,
    LoginURL: 'api/auth/oauth/login?provider=github-0a1b2c',
    LogoutURI: 'https://github.com/logout',
  },
  {
    ID: 'default',
    Name: 'Company SSO',
    Kind: OAuthProviderKind.Custom,
    LoginURL: 'api/auth/oauth/login?provider=default',
    LogoutURI: '',
  },
];

describe('OAuthLoginButtons', () => {
  it('renders one button per provider of the public settings, in their order', () => {
    render(<OAuthLoginButtons providers={providers} />);

    const links = screen.getAllByRole('link');
    expect(links.map((link) => link.textContent?.trim())).toEqual([
      'Login with Google',
      'Login with GitHub',
      'Login with Company SSO',
    ]);
  });

  it('links each button to the server endpoint that starts the login, relative to the page', () => {
    render(<OAuthLoginButtons providers={providers} />);

    // getAttribute, not .href: the link must stay relative to work under a sub-path
    expect(
      screen.getByRole('link', { name: /login with google/i })
    ).toHaveAttribute('href', 'api/auth/oauth/login?provider=google-3f9a1c');
    expect(
      screen.getByRole('link', { name: /login with github/i })
    ).toHaveAttribute('href', 'api/auth/oauth/login?provider=github-0a1b2c');
  });

  it('renders nothing when no provider is configured', () => {
    const { container } = render(<OAuthLoginButtons providers={[]} />);

    expect(container).toBeEmptyDOMElement();
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
  });

  it('renders nothing while the public settings are not loaded', () => {
    const { container } = render(<OAuthLoginButtons />);

    expect(container).toBeEmptyDOMElement();
  });

  it('tells which provider was chosen before leaving the page', async () => {
    const user = userEvent.setup();
    const onSelect = vi.fn();

    render(<OAuthLoginButtons providers={providers} onSelect={onSelect} />);

    const link = screen.getByRole('link', { name: /login with github/i });
    // jsdom does not navigate; keep it from logging a "not implemented" error
    link.addEventListener('click', (e) => e.preventDefault());
    await user.click(link);

    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(onSelect).toHaveBeenCalledWith(providers[1]);
  });
});
