import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { PublicUrlField } from './PublicUrlField';

// The test page is served from the origin of jsdom, at the root
const here = `${window.location.origin}/`;

describe('PublicUrlField', () => {
  it('says nothing when the field is empty or is the address of the page', () => {
    const { rerender } = render(
      <PublicUrlField value="" onChange={() => {}} />
    );
    expect(
      screen.queryByText(/you are looking at portainer/i)
    ).not.toBeInTheDocument();

    rerender(
      <PublicUrlField value={window.location.origin} onChange={() => {}} />
    );
    expect(
      screen.queryByText(/you are looking at portainer/i)
    ).not.toBeInTheDocument();
  });

  it('shows the validation error of an invalid value, and no other message', () => {
    render(
      <PublicUrlField
        value="gateway.example.com/portainer"
        onChange={() => {}}
      />
    );

    expect(
      screen.getByText(/enter the address users reach portainer at/i)
    ).toBeVisible();
    expect(
      screen.queryByText(/you are looking at portainer/i)
    ).not.toBeInTheDocument();
  });

  it('says the current address keeps working only when it is another host', () => {
    render(
      <PublicUrlField
        value="https://gateway.example.com/portainer"
        onChange={() => {}}
      />
    );

    expect(
      screen.getByText(
        /the address you are using now is not affected and keeps working/i
      )
    ).toBeVisible();
    expect(
      screen.getByText(new RegExp(here.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
    ).toBeVisible();
  });

  it('does not say so on the host of the page with another path: that is the address that breaks', () => {
    render(
      <PublicUrlField
        value={`${window.location.origin}/portaner`}
        onChange={() => {}}
      />
    );

    expect(screen.queryByText(/keeps working/i)).not.toBeInTheDocument();
    expect(
      screen.getByText(/is signed out right after signing in/i)
    ).toBeVisible();
    expect(
      screen.getByText(
        /only be corrected from the address of portainer itself/i
      )
    ).toBeVisible();
  });
});
