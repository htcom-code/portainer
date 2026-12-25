import { currentAddress } from '@/react/auth/loginAddress';
import { baseHref } from '@/portainer/helpers/pathHelper';

import { FormControl } from '@@/form-components/FormControl';
import { Input } from '@@/form-components/Input';
import { TextTip } from '@@/Tip/TextTip';

import {
  normalizePublicURL,
  publicUrlPathMismatch,
  validatePublicURL,
} from '../OAuth/validation';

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
  const publicUrl = `${normalizePublicURL(value)}/`;
  const elsewhere = !!value.trim() && !error && publicUrl !== here;
  // same host as this page, another path: this page is reached through the public URL's host, and what is
  // about to be saved cannot be its path
  const wrongPath =
    elsewhere &&
    !!publicUrlPathMismatch(value, window.location.origin, baseHref());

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

      {wrongPath && (
        <div className="form-group">
          <div className="col-sm-12">
            <TextTip color="red">
              You are looking at Portainer through {here}, on the same host as
              this public URL but under another path. Saved like this, everyone
              who comes through this host, you included, is signed out right
              after signing in. It could then only be corrected from the address
              of Portainer itself, not through the gateway.
            </TextTip>
          </div>
        </div>
      )}

      {elsewhere && !wrongPath && (
        <div className="form-group">
          <div className="col-sm-12">
            <TextTip color="orange">
              You are looking at Portainer through {here}, not through this
              address. Check it carefully before saving: users who come through
              the public URL get cookies for exactly that host and path, and
              cannot stay signed in if the path is wrong. The address you are
              using now is not affected and keeps working.
            </TextTip>
          </div>
        </div>
      )}
    </>
  );
}
