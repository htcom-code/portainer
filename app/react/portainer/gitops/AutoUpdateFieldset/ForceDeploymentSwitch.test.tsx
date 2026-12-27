import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';

import { Edition } from '@/react/portainer/feature-flags/enums';
import { init } from '@/react/portainer/feature-flags/feature-flags.service';

import { ForceDeploymentSwitch } from './ForceDeploymentSwitch';

test('can be switched on in this edition', async () => {
  // Without this no feature is limited, and the test would pass with a locked switch.
  init(Edition.CE);

  const onChange = vi.fn();
  render(<ForceDeploymentSwitch checked={false} onChange={onChange} />);

  const toggle = screen.getByRole('checkbox', { name: /force redeployment/i });
  expect(toggle).toBeEnabled();

  await userEvent.click(toggle);

  expect(onChange.mock.calls[0][0]).toBe(true);
});
