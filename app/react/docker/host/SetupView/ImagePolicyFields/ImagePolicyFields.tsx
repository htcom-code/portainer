import { PortainerImagePolicy } from '@api/types.gen';

import { FormControl } from '@@/form-components/FormControl';
import { PortainerSelect } from '@@/form-components/PortainerSelect';
import { InputList } from '@@/form-components/InputList';
import { ItemProps } from '@@/form-components/InputList/InputList';
import { Input } from '@@/form-components/Input';
import { TextTip } from '@@/Tip/TextTip';

type Mode = 'off' | 'warn' | 'block';

const modes: Array<{ value: Mode; label: string }> = [
  { value: 'off', label: 'Off: allow every image' },
  { value: 'warn', label: 'Warn: allow other images, with a warning' },
  { value: 'block', label: 'Block: refuse other images' },
];

interface Props {
  value: PortainerImagePolicy;
  onChange(value: PortainerImagePolicy): void;
}

function SourceItem({ item, onChange, index }: ItemProps<string>) {
  return (
    <Input
      className="w-1/2"
      placeholder="registry.example.com:5000/team"
      aria-label={`Allowed image source ${index + 1}`}
      value={item}
      onChange={(e) => onChange(e.target.value)}
      data-cy={`docker-image-policy-source_${index}`}
    />
  );
}

export function ImagePolicyFields({ value, onChange }: Props) {
  const mode = value.mode || 'off';
  const sources = value.allowedSources || [];

  return (
    <>
      <TextTip color="blue" className="mb-2">
        Restricts which images are started through Portainer in this
        environment. It applies to everyone, administrators included. Running
        containers go on, and an existing container can still be started.
      </TextTip>

      <FormControl
        label="Images from other sources"
        inputId="image-policy-mode"
        size="medium"
      >
        <PortainerSelect<Mode>
          inputId="image-policy-mode"
          data-cy="docker-image-policy-mode"
          value={mode}
          options={modes}
          onChange={(mode) => onChange({ ...value, mode: mode || 'off' })}
        />
      </FormControl>

      {mode !== 'off' && (
        <>
          <InputList<string>
            label="Allowed image sources"
            tooltip="A registry host with an optional path. A path also covers what is below it. Images without a host come from Docker Hub: docker.io/library for official images such as nginx, docker.io/name for the others."
            addLabel="Add source"
            value={sources}
            onChange={(allowedSources) =>
              onChange({ ...value, allowedSources })
            }
            itemBuilder={() => ''}
            item={SourceItem}
            data-cy="docker-image-policy-sources"
          />

          <TextTip color="orange" className="mt-2">
            Portainer does not see what goes past it: commands on the host, and
            containers that have access to the Docker socket, such as CI
            runners. Keep the socket away from containers that do not need it.
          </TextTip>
        </>
      )}
    </>
  );
}
