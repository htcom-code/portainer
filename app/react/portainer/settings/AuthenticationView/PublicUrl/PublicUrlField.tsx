import { currentAddress } from '@/react/auth/loginAddress';

import { FormControl } from '@@/form-components/FormControl';
import { Input } from '@@/form-components/Input';
import { TextTip } from '@@/Tip/TextTip';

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
  const error = validatePublicURL(value);
  const here = currentAddress();
  // a typing mistake here scopes the cookies of the gateway's users to an address that does not exist
  const elsewhere =
    !!value.trim() && !error && `${value.trim().replace(/\/+$/, '')}/` !== here;

  return (
    <>
      <FormControl
        label="Public URL"
        inputId="public_url"
        tooltip="The address users reach Portainer at, for example https://gateway.example.com/portainer when it is published under a sub-path by a gateway. It is used for the OAuth redirect URL, the return after a logout at the provider, and to restrict Portainer's cookies to that path for the users who come through it, so that other applications of the same host do not receive them. Portainer stays reachable at its own address. Leave empty when there is no gateway."
        errors={error}
      >
        <Input
          id="public_url"
          data-cy="settings-public-url-input"
          value={value}
          placeholder="https://gateway.example.com/portainer"
          onChange={(e) => onChange(e.target.value)}
        />
      </FormControl>

      {elsewhere && (
        <div className="form-group">
          <div className="col-sm-12">
            <TextTip color="orange">
              You are looking at Portainer through {here}, not through this
              address. Check it carefully before saving: users who come through
              the public URL get cookies for exactly that host and path, and
              cannot stay signed in if the path is wrong. This address keeps
              working either way.
            </TextTip>
          </div>
        </div>
      )}
    </>
  );
}
