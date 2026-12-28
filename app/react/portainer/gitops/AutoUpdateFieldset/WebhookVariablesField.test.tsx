import { useState } from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';

import { WebhookVariablesField } from './WebhookVariablesField';

function renderField(onChange = vi.fn()) {
  function Wrapper() {
    const [value, setValue] = useState<string[]>([]);
    return (
      <WebhookVariablesField
        value={value}
        onChange={(names) => {
          setValue(names);
          onChange(names);
        }}
      />
    );
  }

  render(<Wrapper />);
  return onChange;
}

test('turns the text into a list of names', async () => {
  const onChange = renderField();

  await userEvent.type(screen.getByRole('textbox'), 'IMAGE_TAG, WEB_TAG,');

  expect(onChange).toHaveBeenLastCalledWith(['IMAGE_TAG', 'WEB_TAG']);
  expect(screen.getByText('?IMAGE_TAG=1.2.3')).toBeVisible();
});

test('refuses a name that is not valid', async () => {
  renderField();

  await userEvent.type(screen.getByRole('textbox'), 'IMAGE-TAG');

  expect(screen.getByText(/IMAGE-TAG is not a valid/)).toBeVisible();
});
