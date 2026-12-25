import { FormControl } from '@@/form-components/FormControl';
import { Input } from '@@/form-components/Input';

import { validatePublicURL } from '../OAuth/validation';

interface Props {
  value?: string;
  onChange(value: string): void;
}

/**
 * The address users reach Portainer at. Portainer cannot tell it from a request when it runs behind a
 * gateway, under a sub-path or not, so the administrator states it.
 */
export function PublicUrlField({ value = '', onChange }: Props) {
  return (
    <FormControl
      label="Public URL"
      inputId="public_url"
      tooltip="The address users reach Portainer at, for example https://gateway.example.com/portainer when it is published under a sub-path by a gateway. It is used for the OAuth redirect URL, the return after a logout at the provider, and to restrict Portainer's cookies to that path so that other applications of the same host do not receive them. Leave empty when Portainer is reached directly."
      errors={validatePublicURL(value)}
    >
      <Input
        id="public_url"
        data-cy="settings-public-url-input"
        value={value}
        placeholder="https://gateway.example.com/portainer"
        onChange={(e) => onChange(e.target.value)}
      />
    </FormControl>
  );
}
