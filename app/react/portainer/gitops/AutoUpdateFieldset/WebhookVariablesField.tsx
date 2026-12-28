import { useState } from 'react';

import { FormControl } from '@@/form-components/FormControl';
import { Input } from '@@/form-components/Input';

export function WebhookVariablesField({
  value,
  onChange,
}: {
  value: string[];
  onChange(value: string[]): void;
}) {
  // Kept as typed: a trailing comma would vanish otherwise
  const [text, setText] = useState(() => value.join(', '));
  const invalidName = value.find((name) => !isVariableName(name));

  return (
    <FormControl
      label="Image tag variables"
      inputId="webhook-variables"
      tooltip="Environment variables of the stack that a call to the webhook may set to an image tag. Separate several names with commas."
      errors={
        invalidName && `${invalidName} is not a valid environment variable name`
      }
    >
      <Input
        id="webhook-variables"
        data-cy="webhook-variables-input"
        value={text}
        placeholder="e.g. IMAGE_TAG"
        onChange={(e) => {
          setText(e.target.value);
          onChange(parseNames(e.target.value));
        }}
      />
      {value.length > 0 && !invalidName && (
        <p className="small text-muted mt-1">
          Add <code>?{value[0]}=1.2.3</code> to the webhook URL to deploy that
          tag. If a signature is required, send the secret in the header{' '}
          <code>X-Gitlab-Token</code>.
        </p>
      )}
    </FormControl>
  );
}

export function isVariableName(name?: string) {
  return !!name && /^[A-Za-z_][A-Za-z0-9_]*$/.test(name);
}

function parseNames(text: string) {
  return text
    .split(',')
    .map((name) => name.trim())
    .filter(Boolean);
}
