import { Checkbox } from '@@/form-components/Checkbox';

import { EventType, eventOptions } from './types';

interface Props {
  /** Distinguishes the fields of a page */
  name: string;
  value: EventType[];
  onChange(value: EventType[]): void;
}

export function EventsField({ name, value, onChange }: Props) {
  return (
    <div className="form-group" role="group" aria-label="Events">
      <span className="col-sm-3 col-lg-2 control-label text-left">Events</span>
      <div className="col-sm-9 col-lg-10 grid gap-x-4 pt-2 lg:grid-cols-2">
        {eventOptions.map((event) => (
          <Checkbox
            key={event.value}
            id={`${name}-${event.value}`}
            data-cy={`notifications-${name}-${event.value}`}
            label={event.label}
            bold={false}
            checked={value.includes(event.value)}
            onChange={(e) => toggle(event.value, e.target.checked)}
          />
        ))}
        <p className="text-muted small mt-1 lg:col-span-2">
          Whether an environment is down is found out with its snapshot, every 5
          minutes by default. Edge Agent environments are not covered.
        </p>
      </div>
    </div>
  );

  function toggle(event: EventType, selected: boolean) {
    const others = value.filter((e) => e !== event);

    onChange(selected ? [...others, event] : others);
  }
}
