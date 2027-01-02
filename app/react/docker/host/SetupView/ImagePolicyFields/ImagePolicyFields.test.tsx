import { useState } from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { PortainerImagePolicy } from '@api/types.gen';

import selectEvent from '@/react/test-utils/react-select';

import { ImagePolicyFields } from './ImagePolicyFields';

function renderFields(initial: PortainerImagePolicy) {
  const onChange = vi.fn();

  function Wrapper() {
    const [value, setValue] = useState(initial);

    return (
      <ImagePolicyFields
        value={value}
        onChange={(value) => {
          onChange(value);
          setValue(value);
        }}
      />
    );
  }

  render(<Wrapper />);

  return onChange;
}

describe('ImagePolicyFields', () => {
  it('asks for sources only when the policy is on', async () => {
    const onChange = renderFields({});

    expect(screen.getByText('Off: allow every image')).toBeVisible();
    expect(screen.queryByText('Allowed image sources')).toBeNull();

    await selectEvent.select(
      screen.getByLabelText('Images from other sources'),
      'Block: refuse other images'
    );

    expect(onChange).toHaveBeenLastCalledWith({ mode: 'block' });
    expect(screen.getByText('Allowed image sources')).toBeVisible();
    expect(screen.getByText(/access to the Docker socket/)).toBeVisible();
  });

  it('edits the sources', async () => {
    const onChange = renderFields({
      mode: 'warn',
      allowedSources: ['registry.example.com'],
    });

    await userEvent.type(
      screen.getByLabelText('Allowed image source 1'),
      '/team'
    );
    await userEvent.click(screen.getByRole('button', { name: /Add source/ }));

    expect(onChange).toHaveBeenLastCalledWith({
      mode: 'warn',
      allowedSources: ['registry.example.com/team', ''],
    });
  });
});
